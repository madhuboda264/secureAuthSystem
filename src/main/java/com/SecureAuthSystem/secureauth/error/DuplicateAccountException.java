package com.SecureAuthSystem.secureauth.error;

public class DuplicateAccountException extends RuntimeException {

	public DuplicateAccountException() {
		super("Username or email is already registered");
	}
}
