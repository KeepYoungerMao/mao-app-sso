package com.mao.sso.auth.login;

import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Service;

import java.time.Duration;

/// ## 登录失败计数的 Redis 服务
///
/// 封装与 `login:attempts:{username}` key 的所有交互，供
/// LoginRateLimitFilter / LoginFailureHandler / LoginSuccessHandler 共用。
///
/// Redis 不可用时所有方法静默降级：计数操作返回 null、锁定检查返回 false，
/// 由调用方自行决定是否走 DB 兜底。
@Slf4j
@Service
public class LoginAttemptService {

	private static final String KEY_PREFIX = "login:attempts:";

	private final StringRedisTemplate stringRedisTemplate;

	public LoginAttemptService(StringRedisTemplate stringRedisTemplate) {
		this.stringRedisTemplate = stringRedisTemplate;
	}

	/// 判断用户是否已达到失败次数阈值（处于锁定状态）。
	///
	/// Redis 不可用时返回 false，调用方应通过 DB locked_at 兜底。
	public boolean isLocked(String username, int maxAttempts) {
		try {
			String attempts = this.stringRedisTemplate.opsForValue().get(KEY_PREFIX + username);
			if (attempts != null) {
				return Integer.parseInt(attempts) >= maxAttempts;
			}
		}
		catch (Exception e) {
			log.debug("Redis 查询登录失败次数异常: username={}", username, e);
		}
		return false;
	}

	/// 记录一次登录失败，自增计数器并刷新 TTL。
	///
	/// @return 当前失败次数；Redis 不可用时返回 null
	public Long recordFailure(String username, Duration ttl) {
		try {
			String key = KEY_PREFIX + username;
			Long attempts = this.stringRedisTemplate.opsForValue().increment(key);
			if (attempts != null) {
				// 每次失败都刷新 TTL：防止「等 14:59 再试一次」绕过
				this.stringRedisTemplate.expire(key, ttl);
			}
			return attempts;
		}
		catch (Exception e) {
			log.warn("Redis 记录登录失败次数异常: username={}", username, e);
			return null;
		}
	}

	/// 清除失败计数（登录成功后调用）。
	public void clearAttempts(String username) {
		try {
			this.stringRedisTemplate.delete(KEY_PREFIX + username);
		}
		catch (Exception e) {
			log.warn("Redis 清除登录失败计数异常: username={}", username, e);
		}
	}

}