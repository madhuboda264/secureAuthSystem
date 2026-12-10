package com.SecureAuthSystem.secureauth;

import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class SecureauthApplicationTests {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private PasswordEncoder passwordEncoder;

	@Test
	void contextLoads() {
	}

	@Test
	void publicHealthEndpointIsAccessibleWithoutAuthentication() throws Exception {
		mockMvc.perform(get("/api/v1/public/health"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status", is("ok")));
	}

	@Test
	void privateEndpointRejectsUnauthenticatedRequests() throws Exception {
		mockMvc.perform(get("/api/v1/private/status"))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error", is("UNAUTHORIZED")));
	}

	@Test
	@WithMockUser
	void privateEndpointAllowsAuthenticatedRequests() throws Exception {
		mockMvc.perform(get("/api/v1/private/status"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status", is("authenticated")));
	}

	@Test
	@WithMockUser(roles = "USER")
	void userCannotAccessAdminEndpoint() throws Exception {
		mockMvc.perform(get("/api/v1/admin/dashboard"))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.error", is("FORBIDDEN")));
	}

	@Test
	@WithMockUser(roles = "ADMIN")
	void adminCanAccessAdminEndpoint() throws Exception {
		mockMvc.perform(get("/api/v1/admin/dashboard"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.status", is("admin access granted")));
	}

	@Test
	void passwordEncoderStoresAOneWayHash() {
		String encodedPassword = passwordEncoder.encode("test-password");

		org.junit.jupiter.api.Assertions.assertNotEquals("test-password", encodedPassword);
		org.junit.jupiter.api.Assertions.assertTrue(passwordEncoder.matches("test-password", encodedPassword));
	}
}
