package com.mao.sso.auth.login;

import com.mao.sso.api.user.UserService;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

/// ## 基于数据库的 UserDetailsService。用户名或邮箱均可登录
///
/// ### 为什么使用 Spring Security 内置 User 作为 Principal
///
/// OAuth 授权记录（oauth2_authorization.attributes）中的 Principal 需要被
/// Jackson 序列化/反序列化（JdbcOAuth2AuthorizationService）。Spring Security 的
/// `CoreJacksonModule` 配置了多态类型校验白名单，仅允许框架内置类型
/// （含 [User]，官方提供
/// UserMixin 支持完整往返）。自定义 UserDetails 实现会被反序列化拒绝，
/// 导致授权码换取 Token 失败。
///
/// 因此 Principal 使用内置 User，业务属性（id/email/displayName）在需要时
/// 按用户名查询数据库获得（见 JwtClaimsCustomizer 与各 Controller）。
///
/// ### 四个账户状态位的来源
///
/// - `enabled` / `accountLocked` / `accountExpired`：直接取自用户表
/// - `credentialsExpired`：由 `credentials_expired_at` 派生
///   （为空表示永不过期）——密码到期后登录直接被拒绝
///
/// 注意：认证失败信息不区分「用户不存在」与「密码错误」，
/// 由登录失败处理器统一返回通用提示，防止用户枚举。
@Service
public class UserDetailsServiceImpl implements UserDetailsService {

	private final UserService userService;

	public UserDetailsServiceImpl(UserService userService) {
		this.userService = userService;
	}

	@Override
	@Transactional(readOnly = true)
	public UserDetails loadUserByUsername(@NonNull String username) throws UsernameNotFoundException {
		return this.userService.findByIdentifier(username)
			.map((user) -> {
				// 暴力破解防护：DB locked_at 兜底（Redis key 丢失/重启后仍能拦截锁定期间登录）
				if (user.getLockedAt() != null && user.getLockedAt().isAfter(Instant.now())) {
					throw new LockedException("账户已被临时锁定，请稍后重试");
				}
				return User.withUsername(user.getUsername())
				.password(user.getPasswordHash())
				.disabled(!user.isEnabled())
				.accountLocked(user.isAccountLocked())
				.accountExpired(user.isAccountExpired())
				.credentialsExpired(user.isCredentialsExpired())
				.authorities(user.getRoleCodes().stream()
					// 角色 code 全小写存储（admin / customer），Spring Security 侧统一加
					// ROLE_ 前缀并大写，使 hasRole("ADMIN") 与 hasAuthority("ROLE_ADMIN") 都成立。
					.map((code) -> (GrantedAuthority) new SimpleGrantedAuthority(
							"ROLE_" + code.toUpperCase(java.util.Locale.ROOT)))
					.toList())
				.build();
				})
			.orElseThrow(() -> new UsernameNotFoundException("用户不存在或凭据无效"));
	}

}
