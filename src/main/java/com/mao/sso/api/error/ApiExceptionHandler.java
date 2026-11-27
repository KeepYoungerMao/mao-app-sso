package com.mao.sso.api.error;

import com.mao.sso.domain.error.ApiResult;
import com.mao.sso.domain.error.BusinessException;
import com.mao.sso.domain.error.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

/// ## REST 控制器（管理 API）的业务异常处理
///
/// 输出 [ApiResult] 信封。
///
/// 仅匹配 `@RestController` 标注的控制器，按 `@Order` 最先检查。
/// 只声明有明确业务语义的异常：
///
/// - [BusinessException] → HTTP status 取 [ErrorCode] 映射，body 带业务码
/// - `MethodArgumentNotValidException` → 400 + 字段错误明细
@Slf4j
@Order(Ordered.HIGHEST_PRECEDENCE)
@RestControllerAdvice(annotations = RestController.class)
public class ApiExceptionHandler {

	@ExceptionHandler(BusinessException.class)
	public ResponseEntity<ApiResult<Void>> handleBusinessException(BusinessException ex,
			HttpServletRequest request) {
		ErrorCode errorCode = ex.getErrorCode();
		log.warn("API 业务异常 uri={} code={} message={}", request.getRequestURI(), errorCode.getCode(),
				ex.getUserMessage());
		return ResponseEntity.status(errorCode.getHttpStatus())
			.body(ApiResult.error(errorCode, ex.getUserMessage()));
	}

	@ExceptionHandler(MethodArgumentNotValidException.class)
	public ResponseEntity<ApiResult<Void>> handleValidationException(MethodArgumentNotValidException ex,
			HttpServletRequest request) {
		String message = ex.getBindingResult()
			.getFieldErrors()
			.stream()
			.map((error) -> error.getField() + ": " + error.getDefaultMessage())
			.reduce((first, second) -> first + "; " + second)
			.orElse(ErrorCode.INVALID_REQUEST.getDefaultMessage());
		log.warn("API 参数校验失败 uri={} errors={}", request.getRequestURI(), message);
		return ResponseEntity.status(HttpStatus.BAD_REQUEST)
			.body(ApiResult.error(ErrorCode.INVALID_REQUEST, message));
	}

}
