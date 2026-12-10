package com.SecureAuthSystem.secureauth.entity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.stream.Collectors;

import jakarta.persistence.EntityManager;

import com.SecureAuthSystem.secureauth.service.DatabaseUserDetailsService;
import com.SecureAuthSystem.secureauth.repository.RoleRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.transaction.annotation.Transactional;

@SpringBootTest
class UserRolePersistenceTests {

	@Autowired
	private EntityManager entityManager;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@Autowired
	private DatabaseUserDetailsService userDetailsService;

	@Autowired
	private RoleRepository roleRepository;

	@Test
	@Transactional
	void persistsUsersAndTheirRoles() {
		Role userRole = roleRepository.findByName(RoleName.ROLE_USER).orElseThrow();
		User user = new User(
				"phase-two-user",
				"phase-two-user@example.com",
				passwordEncoder.encode("test-password"));
		user.addRole(userRole);

		entityManager.persist(user);
		entityManager.flush();
		Long userId = user.getId();

		entityManager.clear();
		User reloadedUser = entityManager.find(User.class, userId);

		assertEquals(
				Set.of(RoleName.ROLE_USER),
				reloadedUser.getRoles().stream()
						.map(Role::getName)
						.collect(Collectors.toSet()));
	}

	@Test
	@Transactional
	void loadsHashedPasswordAndRoleAuthoritiesFromDatabase() {
		Role userRole = roleRepository.findByName(RoleName.ROLE_USER).orElseThrow();
		Role adminRole = roleRepository.findByName(RoleName.ROLE_ADMIN).orElseThrow();
		User user = new User(
				"phase-three-user",
				"phase-three-user@example.com",
				passwordEncoder.encode("test-password"));
		user.addRole(userRole);
		user.addRole(adminRole);

		entityManager.persist(user);
		entityManager.flush();
		entityManager.clear();

		UserDetails userDetails = userDetailsService.loadUserByUsername("phase-three-user");

		assertTrue(passwordEncoder.matches("test-password", userDetails.getPassword()));
		assertEquals(
				Set.of("ROLE_USER", "ROLE_ADMIN"),
				userDetails.getAuthorities().stream()
						.map(authority -> authority.getAuthority())
						.collect(Collectors.toSet()));
	}

	@Test
	void rejectsUnknownUsernames() {
		assertThrows(
				UsernameNotFoundException.class,
				() -> userDetailsService.loadUserByUsername("missing-user"));
	}
}
