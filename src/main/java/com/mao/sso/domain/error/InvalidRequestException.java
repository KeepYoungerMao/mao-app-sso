package com.mao.sso.domain.error;

/// ## 请求参数不合法
///
/// 可预期的业务校验失败 → HTTP 400，code 10000。
///
/// 与 `IllegalArgumentException` 的区别：本异常继承 [BusinessException]，
/// 会被映射为 **400** 并把 message 原样返回给调用方；
/// 而裸的 `IllegalArgumentException` 会落到兜底的 `Exception` 处理器变成 500，
/// 让「参数填错」看起来像「服务器出错」。服务层校验失败一律抛本异常。
public class InvalidRequestException extends BusinessException {

	public InvalidRequestException(String userMessage) {
		super(ErrorCode.INVALID_REQUEST, userMessage);
	}

	public InvalidRequestException(String userMessage, Throwable cause) {
		super(ErrorCode.INVALID_REQUEST, userMessage, cause);
	}

}
