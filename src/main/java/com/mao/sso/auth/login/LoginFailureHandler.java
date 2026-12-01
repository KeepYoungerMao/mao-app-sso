package com.mao.sso.auth.login;

import java.time.Duration;
import java.time.Instant;

import com.mao.sso.auth.config.SsoProperties;
import com.mao.sso.domain.mapper.UserMapper;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import java.io.IOException;

/// ## 登录失败处理器
///
/// 防用户枚举：无论失败原因是「用户不存在」「密码错误」还是「账户被禁用/锁定」，
/// 对用户统一返回通用提示；详细原因仅在服务端日志中记录。
///
/// 暴力破解防护：每次失败在 Redis 中递增计数，达到阈值后写入 DB locked_at。
@Slf4j
@Component
public class LoginFailureHandler extends SimpleUrlAuthenticationFailureHandler {

	private final LoginAttemptService attemptService;

	private final UserMapper userMapper;

	private final int maxAttempts;

	private final Duration lockDuration;

	public LoginFailureHandler(LoginAttemptService attemptService, UserMapper userMapper,
			SsoProperties ssoProperties) {
		this.attemptService = attemptService;
		this.userMapper = userMapper;
		this.maxAttempts = ssoProperties.getBruteForce().getMaxAttempts();
		this.lockDuration = ssoProperties.getBruteForce().getLockDuration();
		// 必须带 =true：?error 是「空值参数」，Spring 把它转成 boolean 时会抛
		// MethodArgumentTypeMismatchException（Invalid boolean value []），登录页直接 500
		setDefaultFailureUrl("/login?error=true");
	}

	@Override
	public void onAuthenticationFailure(HttpServletRequest request,
                                        @NonNull HttpServletResponse response,
                                        AuthenticationException exception) throws IOException, ServletException {
		String username = request.getParameter("username");
		log.info("登录失败: username={} reason={}", username, exception.getClass().getSimpleName());
		super.onAuthenticationFailure(request, response, exception);

		// 暴力破解防护：Redis 计数 + 达阈值写 DB
		if (StringUtils.hasText(username)) {
			recordFailure(username.trim());
		}
	}

	private void recordFailure(String username) {
		Long attempts = this.attemptService.recordFailure(username, this.lockDuration);
		if (attempts != null && attempts >= this.maxAttempts) {
			lockUserInDb(username);
			log.warn("用户登录已被锁定: username={} attempts={}", username, attempts);
		}
	}

	private void lockUserInDb(String username) {
		try {
			Instant lockedUntil = Instant.now().plus(this.lockDuration);
			this.userMapper.findByUsername(username).ifPresent((user) -> {
				this.userMapper.updateLockedAt(user.getId(), lockedUntil, user.getUsername());
				log.info("已写入 DB locked_at: username={} lockedUntil={}", username, lockedUntil);
			});
		}
		catch (Exception e) {
			log.warn("无法写入 DB locked_at: username={}", username, e);
		}
	}

}
