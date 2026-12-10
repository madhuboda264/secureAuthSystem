package com.SecureAuthSystem.secureauth.error;

import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class ApiExceptionHandler {

	@ExceptionHandler(MethodArgumentNotValidException.class)
	public ResponseEntity<ApiError> handleValidation(MethodArgumentNotValidException exception) {
		return ResponseEntity.badRequest()
				.body(new ApiError("VALIDATION_FAILED", "Request fields are invalid"));
	}

	@ExceptionHandler(InvalidRequestException.class)
	public ResponseEntity<ApiError> handleInvalidRequest(InvalidRequestException exception) {
		return ResponseEntity.badRequest()
				.body(new ApiError("VALIDATION_FAILED", exception.getMessage()));
	}

	@ExceptionHandler(DuplicateAccountException.class)
	public ResponseEntity<ApiError> handleDuplicateAccount(DuplicateAccountException exception) {
		return ResponseEntity.status(HttpStatus.CONFLICT)
				.body(new ApiError("ACCOUNT_CONFLICT", exception.getMessage()));
	}

	@ExceptionHandler(DataIntegrityViolationException.class)
	public ResponseEntity<ApiError> handleDataConflict(DataIntegrityViolationException exception) {
		return ResponseEntity.status(HttpStatus.CONFLICT)
				.body(new ApiError("ACCOUNT_CONFLICT", "Username or email is already registered"));
	}

	@ExceptionHandler(AuthenticationException.class)
	public ResponseEntity<ApiError> handleAuthenticationFailure(AuthenticationException exception) {
		return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
				.body(new ApiError("INVALID_CREDENTIALS", "Username or password is incorrect"));
	}
}
