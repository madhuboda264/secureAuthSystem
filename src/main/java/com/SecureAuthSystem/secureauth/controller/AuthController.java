package com.SecureAuthSystem.secureauth.controller;

import java.util.Set;
import java.util.Locale;
import java.util.stream.Collectors;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;

import com.SecureAuthSystem.secureauth.dto.AuthResponse;
import com.SecureAuthSystem.secureauth.dto.CsrfResponse;
import com.SecureAuthSystem.secureauth.dto.LoginRequest;
import com.SecureAuthSystem.secureauth.dto.RegisterRequest;
import com.SecureAuthSystem.secureauth.entity.User;
import com.SecureAuthSystem.secureauth.service.AuthService;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

	private final AuthService authService;
	private final AuthenticationManager authenticationManager;
	private final SecurityContextRepository securityContextRepository;

	public AuthController(
			AuthService authService,
			AuthenticationManager authenticationManager,
			SecurityContextRepository securityContextRepository) {
		this.authService = authService;
		this.authenticationManager = authenticationManager;
		this.securityContextRepository = securityContextRepository;
	}

	@GetMapping("/csrf")
	public CsrfResponse csrfToken(CsrfToken csrfToken) {
		return new CsrfResponse(csrfToken.getToken());
	}

	@PostMapping("/register")
	@ResponseStatus(HttpStatus.CREATED)
	public AuthResponse register(@Valid @RequestBody RegisterRequest request) {
		User user = authService.register(request);
		return new AuthResponse(
				user.getUsername(),
				user.getRoles().stream()
						.map(role -> role.getName().name())
						.collect(Collectors.toUnmodifiableSet()));
	}

	@PostMapping("/login")
	public AuthResponse login(
			@Valid @RequestBody LoginRequest request,
			HttpServletRequest httpRequest,
			HttpServletResponse httpResponse) {
		Authentication authentication = authenticationManager.authenticate(
				UsernamePasswordAuthenticationToken.unauthenticated(
						request.username().trim().toLowerCase(Locale.ROOT),
						request.password()));

		if (httpRequest.getSession(false) != null) {
			httpRequest.changeSessionId();
		}

		SecurityContext context = SecurityContextHolder.createEmptyContext();
		context.setAuthentication(authentication);
		SecurityContextHolder.setContext(context);
		securityContextRepository.saveContext(context, httpRequest, httpResponse);

		Set<String> roles = authentication.getAuthorities().stream()
				.map(authority -> authority.getAuthority())
				.filter(authority -> authority.startsWith("ROLE_"))
				.collect(Collectors.toUnmodifiableSet());
		return new AuthResponse(authentication.getName(), roles);
	}
}
