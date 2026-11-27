package com.mao.sso.domain.error;

import com.fasterxml.jackson.annotation.JsonInclude;

import lombok.Getter;

/// ## API 统一响应信封
///
/// `{code, message, data}`。
///
/// - 成功：`code=0`，`data` 为业务数据
/// - 失败：`code` 为 [ErrorCode] 的数字码，`data` 恒为 null
///   （序列化时省略该字段，body 只有 `{code, message}`）
///
/// 错误响应的 HTTP status 由 [ErrorCode#getHttpStatus] 映射；
/// 无法映射的统一 500。调用方判断业务结果应以 body 的 `code` 为准。
@Getter
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiResult<T> {

	private final int code;

	private final String message;

	private final T data;

	private ApiResult(int code, String message, T data) {
		this.code = code;
		this.message = message;
		this.data = data;
	}

	/// 成功响应：`{code:0, message:"ok", data:...}`
	public static <T> ApiResult<T> ok(T data) {
		return new ApiResult<>(ErrorCode.SUCCESS.getCode(), ErrorCode.SUCCESS.getDefaultMessage(), data);
	}

	/// 错误响应：`{code, message}`，data 序列化时省略
	public static <T> ApiResult<T> error(ErrorCode errorCode, String message) {
		return new ApiResult<>(errorCode.getCode(), message, null);
	}

}
