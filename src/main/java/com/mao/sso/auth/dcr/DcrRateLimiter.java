package com.mao.sso.auth.dcr;

import com.mao.sso.domain.support.ClientIpResolver;
import lombok.extern.slf4j.Slf4j;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.LongSupplier;

/// ## 动态客户端注册的按客户端 IP 限流器（固定窗口，1 分钟）
///
/// 仅做频率保护（防止单 IP 暴力探测预录入列表），不再与白名单策略耦合。
///
/// ### 客户端 IP 解析
///
/// 委托给 [ClientIpResolver]，与 LoginRateLimitFilter 共用同一套解析逻辑。
@Slf4j
public final class DcrRateLimiter {

	private static final long WINDOW_MILLIS = 60_000L;

	/// 窗口表跟踪的客户端上限：防止伪造大量来源地址把内存撑爆
	private static final int MAX_TRACKED_CLIENTS = 10_000;

	/// 超过上限后的共享桶，按整体配额限流（宁可整体偏严，也不无限增长）
	private static final String OVERFLOW_KEY = "__overflow__";

	/// 过期清理的最小间隔，避免每个请求都做一次 O(n) 扫描
	private static final long PURGE_INTERVAL_MILLIS = 1_000L;

	private final int limitPerMinute;

	private final Map<String, Window> windows = new ConcurrentHashMap<>();

	/// 时间源，测试可注入固定时钟以获得确定性
	private final LongSupplier clock;

	private volatile long lastPurgeMillis;

	public DcrRateLimiter(int limitPerMinute) {
		this(limitPerMinute, System::currentTimeMillis);
	}

	DcrRateLimiter(int limitPerMinute, LongSupplier clock) {
		this.limitPerMinute = limitPerMinute;
		this.clock = clock;
	}

	/// 判定当前请求是否允许注册；超限抛出 [DcrRejectedException]
	public void check() {
		if (this.limitPerMinute <= 0) {
			return;
		}
		String clientKey = ClientIpResolver.resolve();
		if (this.windows.size() >= MAX_TRACKED_CLIENTS && !this.windows.containsKey(clientKey)) {
			clientKey = OVERFLOW_KEY;
		}
		long now = this.clock.getAsLong();
		long currentWindow = now / WINDOW_MILLIS;
		Window window = this.windows.computeIfAbsent(clientKey, (_) -> new Window(currentWindow));
		if (window.startedWindow != currentWindow) {
			synchronized (window) {
				if (window.startedWindow != currentWindow) {
					window.startedWindow = currentWindow;
					window.count.set(0);
				}
			}
		}
		int current = window.count.incrementAndGet();
		if (current > this.limitPerMinute) {
			log.warn("动态客户端注册被限流: clientKey={} limit={}/min", clientKey, this.limitPerMinute);
			throw new DcrRejectedException("invalid_request",
					"注册过于频繁：单 IP 每分钟最多 " + this.limitPerMinute + " 次客户端注册，请稍后重试");
		}
		purgeExpired(currentWindow, now);
	}

	private void purgeExpired(long currentWindow, long now) {
		if (this.windows.size() < 128) {
			return;
		}
		if (now - this.lastPurgeMillis < PURGE_INTERVAL_MILLIS) {
			return;
		}
		this.lastPurgeMillis = now;
		this.windows.entrySet().removeIf((entry) -> entry.getValue().startedWindow < currentWindow);
	}

	private static final class Window {

		private volatile long startedWindow;

		private final AtomicInteger count = new AtomicInteger();

		private Window(long startedWindow) {
			this.startedWindow = startedWindow;
		}

	}

}
