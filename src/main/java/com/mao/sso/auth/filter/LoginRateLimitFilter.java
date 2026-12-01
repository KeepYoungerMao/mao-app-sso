package com.mao.sso.auth.filter;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.mao.sso.auth.config.SsoProperties;
import com.mao.sso.auth.config.SsoProperties.BruteForce;
import com.mao.sso.auth.config.SsoProperties.RateLimit;
import com.mao.sso.domain.support.ClientIpResolver;
import com.mao.sso.auth.login.LoginAttemptService;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.io.PrintWriter;
import java.time.Duration;

/// ## 登录限流过滤器
///
/// 保护 POST /login 免受暴力破解与 CPU 消耗型 DoS。
///
/// ### 两层防护
///
/// 1. IP 令牌桶限流（Bucket4j + Caffeine 本地内存，每 Pod 独立）：
///    限制单个 IP 的瞬时并发与长期频率，防止攻击者压垮 Pod CPU
/// 2. 用户失败计数锁定（Redis，跨 Pod 共享）：
///    同一用户连续失败 N 次后拒绝所有登录尝试，防止换 IP 攻击同一用户名
///
/// Redis 不可用时静默跳过用户锁定检查（不阻塞正常登录），DB 中
/// `users.locked_at` 作为兜底在认证阶段继续生效。
@Slf4j
@Component
public class LoginRateLimitFilter extends OncePerRequestFilter {

	private static final String LOGIN_PATH = "/login";

	private final LoginAttemptService attemptService;

	private final int maxAttempts;

	private final Bandwidth bucketBandwidth;

	private final Cache<String, Bucket> bucketCache;

	public LoginRateLimitFilter(LoginAttemptService attemptService, SsoProperties ssoProperties) {
		this.attemptService = attemptService;
		BruteForce bf = ssoProperties.getBruteForce();
		this.maxAttempts = bf.getMaxAttempts();
		RateLimit rl = bf.getRateLimit();
		this.bucketBandwidth = Bandwidth.builder()
			.capacity(rl.getBucketCapacity())
			.refillIntervally(rl.getRefillTokens(), Duration.ofSeconds(rl.getRefillSeconds()))
			.build();
		this.bucketCache = Caffeine.newBuilder()
			.expireAfterAccess(Duration.ofSeconds(rl.getCacheExpireSeconds()))
			.maximumSize(rl.getCacheMaxSize())
			.build();
	}

	@Override
	protected void doFilterInternal(@NonNull HttpServletRequest request,
	                                @NonNull HttpServletResponse response,
	                                @NonNull FilterChain filterChain) throws ServletException, IOException {
		// 只拦截 POST /login
		if (!"POST".equalsIgnoreCase(request.getMethod()) || !LOGIN_PATH.equals(request.getServletPath())) {
			filterChain.doFilter(request, response);
			return;
		}

		// Layer 1: IP 令牌桶限流
		String clientIp = ClientIpResolver.resolve(request);
		Bucket bucket = this.bucketCache.get(clientIp,
				(_) -> Bucket.builder().addLimit(this.bucketBandwidth).build());
		if (!bucket.tryConsume(1)) {
			log.warn("IP 登录限流触发: clientIp={}", clientIp);
			write429(response, "请求过于频繁，请稍后重试");
			return;
		}

		// Layer 2: 用户失败计数锁定检查
		String username = request.getParameter("username");
		if (StringUtils.hasText(username)) {
			if (this.attemptService.isLocked(username.trim(), this.maxAttempts)) {
				log.warn("用户登录被锁定（Filter 拦截）: username={}", username.trim());
				write429(response, "账户已锁定，请稍后重试");
				return;
			}
		}

		filterChain.doFilter(request, response);
	}

	private static void write429(HttpServletResponse response, String message) throws IOException {
		response.setStatus(HttpStatus.TOO_MANY_REQUESTS.value());
		response.setContentType("application/json;charset=UTF-8");
		PrintWriter writer = response.getWriter();
		writer.write("{\"code\":10429,\"message\":\"" + message + "\"}");
		writer.flush();
	}

}