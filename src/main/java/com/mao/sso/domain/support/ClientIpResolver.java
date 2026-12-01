package com.mao.sso.domain.support;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

/// ## 客户端真实 IP 解析器
///
/// 部署在 Nginx / ALB / K8s Ingress 之后时，`getRemoteAddr()` 返回的是代理地址。
/// 需要从 `X-Forwarded-For` 从右往左取第一个公网地址才能拿到真实客户端 IP。
///
/// ### 取值规则
///
/// 1. 直连（对端是公网地址）→ 用 `remoteAddr`，不读任何转发头。
///    客户端自己能设置 `X-Forwarded-For`，直连场景信任它等于给出绕过限流的开关。
/// 2. 经代理（对端是回环/内网地址）→ 从 `X-Forwarded-For` 从右往左取第一个
///    非内网地址。`X-Real-IP` 作为兜底。
///
/// 该算法与 Tomcat 的 `RemoteIpValve`（`server.forward-headers-strategy=native`）等价。
///
/// 供 DcrRateLimiter 与 LoginRateLimitFilter 共用，避免 ~100 行重复代码。
public final class ClientIpResolver {

	private ClientIpResolver() {
	}

	/// 从当前请求上下文解析（用于无参方法，如 DcrRateLimiter.check()）
	public static String resolve() {
		if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes)) {
			return "unknown";
		}
		return resolveFromRequest(attributes.getRequest());
	}

	/// 从 HttpServletRequest 解析
	public static String resolve(HttpServletRequest request) {
		return resolveFromRequest(request);
	}

	// ---------- 内部实现 ----------

	private static String resolveFromRequest(HttpServletRequest request) {
		String remoteAddr = request.getRemoteAddr();
		// 直连：对端就是客户端本身，只认它，不信任可被伪造的转发头
		if (isPublicAddress(remoteAddr)) {
			return remoteAddr;
		}
		// 代理后：转发链从右往左第一个公网地址才是真实客户端
		String forwarded = rightmostPublicAddress(request.getHeader("X-Forwarded-For"));
		if (forwarded != null) {
			return forwarded;
		}
		String realIp = request.getHeader("X-Real-IP");
		if (realIp != null && !realIp.isBlank()) {
			return realIp.trim();
		}
		return (remoteAddr != null && !remoteAddr.isBlank()) ? remoteAddr : "unknown";
	}

	private static String rightmostPublicAddress(String header) {
		if (header == null || header.isBlank()) {
			return null;
		}
		String[] parts = header.split(",");
		for (int i = parts.length - 1; i >= 0; i--) {
			String candidate = parts[i].trim();
			if (!candidate.isEmpty() && isPublicAddress(candidate)) {
				return candidate;
			}
		}
		return null;
	}

	/// 判断是否为可路由的公网地址。
	///
	/// 解析失败、空值、回环、私有段、链路本地一律视为非公网。
	static boolean isPublicAddress(String address) {
		String value = normalize(address);
		if (value == null) {
			return false;
		}
		if (value.indexOf(':') >= 0) {
			String lower = value.toLowerCase();
			return !(lower.equals("::1") || lower.equals("::") || lower.startsWith("fe80:")
					|| lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("::ffff:127."));
		}
		String[] octets = value.split("\\.");
		if (octets.length != 4) {
			return false;
		}
		int first;
		int second;
		try {
			first = Integer.parseInt(octets[0]);
			second = Integer.parseInt(octets[1]);
		}
		catch (NumberFormatException ex) {
			return false;
		}
		if (first == 0 || first == 10 || first == 127) {
			return false;
		}
		if (first == 172 && second >= 16 && second <= 31) {
			return false;
		}
		if (first == 192 && second == 168) {
			return false;
		}
        return first != 169 || second != 254;
    }

	/// 去掉 IPv6 的方括号与 IPv4 的端口后缀，返回纯地址；无法识别时返回 null
	private static String normalize(String address) {
		if (address == null || address.isBlank()) {
			return null;
		}
		String value = address.trim();
		if (value.startsWith("[")) {
			int end = value.indexOf(']');
			return (end > 1) ? value.substring(1, end) : null;
		}
		int firstColon = value.indexOf(':');
		if (firstColon >= 0 && firstColon == value.lastIndexOf(':')) {
			// 单冒号：IPv4:port
			return value.substring(0, firstColon);
		}
		return value;
	}

}