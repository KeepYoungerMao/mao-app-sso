package com.mao.sso.auth.login;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationFailureHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/// ## 登录失败处理器
///
/// 防用户枚举：无论失败原因是「用户不存在」「密码错误」还是「账户被禁用/锁定」，
/// 对用户统一返回通用提示；详细原因仅在服务端日志中记录。
@Slf4j
@Component
public class LoginFailureHandler extends SimpleUrlAuthenticationFailureHandler {

	public LoginFailureHandler() {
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
	}

}
