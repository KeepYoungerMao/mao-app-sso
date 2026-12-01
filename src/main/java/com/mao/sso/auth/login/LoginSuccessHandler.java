package com.mao.sso.auth.login;

import com.mao.sso.api.user.UserService;
import com.mao.sso.domain.mapper.UserMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.util.Objects;

/// ## 登录成功处理器
///
/// - 优先跳转到登录前保存的请求（OAuth 2.1 授权流程依赖此行为）
/// - 其次支持 `?redirect=` 参数，但必须是站内地址
/// - 默认跳转首页
///
/// 防开放重定向：所有跳转目标必须经过 [isSafeRedirect] 校验——
/// 仅允许站内相对地址，或与当前请求同源（scheme/host/port 一致）的绝对地址；
/// 拒绝跨域绝对地址、协议相对地址（//evil.com）与反斜杠变体（/\evil.com）。
///
/// 注意：Spring Security 7 的 saved request URL 为绝对地址
/// （如 [...](http://localhost:8080/oauth2/authorize)?...），因此必须做同源比较而非简单的相对地址判断。
@Slf4j
@Component
public class LoginSuccessHandler extends SavedRequestAwareAuthenticationSuccessHandler {

	private final RequestCache requestCache = new HttpSessionRequestCache();

	private final UserService userService;

	private final LoginAttemptService attemptService;

	private final UserMapper userMapper;

	public LoginSuccessHandler(UserService userService, LoginAttemptService attemptService,
			UserMapper userMapper) {
		this.userService = userService;
		this.attemptService = attemptService;
		this.userMapper = userMapper;
		setDefaultTargetUrl("/");
		setAlwaysUseDefaultTargetUrl(false);
		setRequestCache(this.requestCache);
	}

	@Override
	public void onAuthenticationSuccess(@NonNull HttpServletRequest request,
                                        @NonNull HttpServletResponse response,
                                        @NonNull Authentication authentication) throws IOException {

		String targetUrl = resolveTargetUrl(request, response);
		if (!isSafeRedirect(targetUrl, request)) {
			log.warn("拦截不安全的登录跳转目标: {}", targetUrl);
			targetUrl = "/";
		}
		recordLogin(authentication);
		// 暴力破解防护：登录成功后清除失败计数与锁定状态
		clearLoginAttempts(authentication);
		// must_change_password 是「软」标记：不阻断登录，但在没有待恢复的授权请求时
		// 引导用户先去改密，避免初始密码被长期沿用。
		if ("/".equals(targetUrl) && mustChangePassword(authentication)) {
			targetUrl = "/profile?passwordChangeRequired=true";
		}
		log.info("登录成功: username={} 跳转目标: {}", authentication.getName(), targetUrl);
		getRedirectStrategy().sendRedirect(request, response, targetUrl);
		clearAuthenticationAttributes(request);
	}

	/// 记录最后登录时间；失败不影响登录主流程
	private void recordLogin(Authentication authentication) {
		try {
			this.userService.recordLogin(authentication.getName());
		}
		catch (RuntimeException ex) {
			log.warn("记录登录时间失败: username={} reason={}", authentication.getName(), ex.getMessage());
		}
	}

	/// 登录成功后清除暴力破解防护的失败计数与 DB 锁定标记
	private void clearLoginAttempts(Authentication authentication) {
		String username = authentication.getName();
		this.attemptService.clearAttempts(username);
		try {
			this.userMapper.findByUsername(username).ifPresent((user) -> {
				this.userMapper.updateLockedAt(user.getId(), null, username);
			});
		}
		catch (Exception e) {
			log.warn("清除 DB locked_at 异常: username={}", username, e);
		}
	}

	private boolean mustChangePassword(Authentication authentication) {
		try {
			return this.userService.findByUsername(authentication.getName())
				.map(com.mao.sso.domain.account.User::isMustChangePassword)
				.orElse(false);
		}
		catch (RuntimeException ex) {
			return false;
		}
	}

	private String resolveTargetUrl(HttpServletRequest request, HttpServletResponse response) {
		SavedRequest savedRequest = this.requestCache.getRequest(request, response);
		if (savedRequest != null && isSafeRedirect(savedRequest.getRedirectUrl(), request)) {
			return savedRequest.getRedirectUrl();
		}
		String redirectParameter = request.getParameter("redirect");
		if (StringUtils.hasText(redirectParameter) && isSafeRedirect(redirectParameter, request)) {
			return redirectParameter;
		}
		return "/";
	}

	/// 校验跳转目标是否安全：站内相对地址，或与当前请求同源的绝对地址
	static boolean isSafeRedirect(String url, HttpServletRequest request) {
		if (!StringUtils.hasText(url)) {
			return false;
		}
		if (url.startsWith("//") || url.startsWith("/\\")) {
			return false;
		}
		org.springframework.web.util.UriComponents uri;
		try {
			uri = UriComponentsBuilder.fromUriString(url).build();
		}
		catch (IllegalArgumentException ex) {
			return false;
		}
		if (uri.getHost() != null) {
			// 绝对地址：必须与当前请求同源（scheme / host / port 一致）
			if (!Objects.equals(uri.getScheme(), request.getScheme())
					|| !Objects.equals(uri.getHost(), request.getServerName())) {
				return false;
			}
			int uriPort = uri.getPort();
			int requestPort = request.getServerPort();
			int defaultPort = "https".equals(uri.getScheme()) ? 443 : 80;
			return (uriPort == -1 ? defaultPort : uriPort) == requestPort;
		}
		// 相对地址：必须以单个 "/" 开头，且路径部分不含 scheme 或反斜杠
		if (!url.startsWith("/")) {
			return false;
		}
		String path = url.split("[?#]")[0];
		return !path.contains(":") && !path.contains("\\") && !url.contains("\\");
	}

}
