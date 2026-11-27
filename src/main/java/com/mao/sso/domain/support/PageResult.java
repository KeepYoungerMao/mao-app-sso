package com.mao.sso.domain.support;

import java.util.List;

/// ## 公共分页响应体
///
/// 不可变对象：全部字段 `final`，只提供 `@Getter`（字段为 `final` 时
/// Lombok 不生成 setter），保留 `getPageNum()` 等既有方法签名，调用方无需改动。
///
/// @param <T> 记录类型
public record PageResult<T>(int pageNum, int pageSize, long total, List<T> records) {

	public PageResult(int pageNum, int pageSize, long total, List<T> records) {
		this.pageNum = pageNum;
		this.pageSize = pageSize;
		this.total = total;
		this.records = (records != null) ? records : List.of();
	}

}
