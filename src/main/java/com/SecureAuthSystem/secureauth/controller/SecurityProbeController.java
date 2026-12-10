package com.SecureAuthSystem.secureauth.controller;

import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class SecurityProbeController {

	@GetMapping("/public/health")
	public Map<String, String> health() {
		return Map.of("status", "ok");
	}

	@GetMapping("/private/status")
	public Map<String, String> privateStatus() {
		return Map.of("status", "authenticated");
	}

	@GetMapping("/user/profile")
	public Map<String, Object> userProfile(Authentication authentication) {
		return Map.of(
				"username", authentication.getName(),
				"roles", authentication.getAuthorities().stream()
						.map(authority -> authority.getAuthority())
						.filter(authority -> authority.startsWith("ROLE_"))
						.collect(Collectors.toUnmodifiableSet()));
	}

	@GetMapping("/admin/dashboard")
	public Map<String, String> adminDashboard() {
		return Map.of("status", "admin access granted");
	}
}
