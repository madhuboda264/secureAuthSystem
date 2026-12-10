package com.SecureAuthSystem.secureauth.service;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

import com.SecureAuthSystem.secureauth.dto.RegisterRequest;
import com.SecureAuthSystem.secureauth.entity.Role;
import com.SecureAuthSystem.secureauth.entity.RoleName;
import com.SecureAuthSystem.secureauth.entity.User;
import com.SecureAuthSystem.secureauth.error.DuplicateAccountException;
import com.SecureAuthSystem.secureauth.error.InvalidRequestException;
import com.SecureAuthSystem.secureauth.repository.RoleRepository;
import com.SecureAuthSystem.secureauth.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

	private static final int BCRYPT_MAX_PASSWORD_BYTES = 72;

	private final UserRepository userRepository;
	private final RoleRepository roleRepository;
	private final PasswordEncoder passwordEncoder;

	public AuthService(
			UserRepository userRepository,
			RoleRepository roleRepository,
			PasswordEncoder passwordEncoder) {
		this.userRepository = userRepository;
		this.roleRepository = roleRepository;
		this.passwordEncoder = passwordEncoder;
	}

	@Transactional
	public User register(RegisterRequest request) {
		String username = request.username().trim().toLowerCase(Locale.ROOT);
		String email = request.email().trim().toLowerCase(Locale.ROOT);

		if (request.password().getBytes(StandardCharsets.UTF_8).length > BCRYPT_MAX_PASSWORD_BYTES) {
			throw new InvalidRequestException("Password must not exceed 72 UTF-8 bytes");
		}
		if (userRepository.existsByUsername(username) || userRepository.existsByEmail(email)) {
			throw new DuplicateAccountException();
		}

		Role userRole = roleRepository.findByName(RoleName.ROLE_USER)
				.orElseThrow(() -> new IllegalStateException("Default user role is not initialized"));

		User user = new User(username, email, passwordEncoder.encode(request.password()));
		user.addRole(userRole);
		return userRepository.save(user);
	}
}
