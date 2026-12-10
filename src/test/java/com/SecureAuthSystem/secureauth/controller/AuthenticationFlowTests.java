package com.SecureAuthSystem.secureauth.controller;

import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.UUID;

import com.SecureAuthSystem.secureauth.dto.LoginRequest;
import com.SecureAuthSystem.secureauth.dto.RegisterRequest;
import tools.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
class AuthenticationFlowTests {

	@Autowired
	private MockMvc mockMvc;

	@Autowired
	private ObjectMapper objectMapper;

	@Test
	void registrationLoginAndLogoutUseAProtectedSession() throws Exception {
		String suffix = UUID.randomUUID().toString().replace("-", "");
		String username = "auth" + suffix;
		String password = "secure-password-123";
		RegisterRequest registration = new RegisterRequest(
				username,
				username + "@example.com",
				password);

		mockMvc.perform(post("/api/v1/auth/register")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(registration)))
				.andExpect(status().isCreated())
				.andExpect(jsonPath("$.username", is(username)))
				.andExpect(jsonPath("$.roles[0]", is("ROLE_USER")));

		MvcResult csrfResult = mockMvc.perform(get("/api/v1/auth/csrf"))
				.andExpect(status().isOk())
				.andReturn();
		MockHttpSession preAuthenticationSession =
				(MockHttpSession) csrfResult.getRequest().getSession(false);
		assertNotNull(preAuthenticationSession);
		String oldSessionId = preAuthenticationSession.getId();

		LoginRequest login = new LoginRequest(username, password);
		MvcResult loginResult = mockMvc.perform(post("/api/v1/auth/login")
						.session(preAuthenticationSession)
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(login)))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.username", is(username)))
				.andReturn();

		MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);
		assertNotNull(session);
		assertNotEquals(oldSessionId, session.getId());

		mockMvc.perform(get("/api/v1/user/profile").session(session))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.username", is(username)))
				.andExpect(jsonPath("$.roles[0]", is("ROLE_USER")));

		mockMvc.perform(post("/api/v1/auth/logout").session(session).with(csrf()))
				.andExpect(status().isNoContent());
		assertTrue(session.isInvalid());
	}

	@Test
	void csrfTokenCanBeFetchedAndIsRequiredForRegistration() throws Exception {
		mockMvc.perform(get("/api/v1/auth/csrf"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.token").isNotEmpty());

		RegisterRequest registration = new RegisterRequest(
				"csrf" + UUID.randomUUID().toString().replace("-", ""),
				"csrf-" + UUID.randomUUID() + "@example.com",
				"secure-password-123");

		mockMvc.perform(post("/api/v1/auth/register")
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(registration)))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.error", is("FORBIDDEN")));
	}

	@Test
	void loginAndLogoutAlsoRequireCsrfTokens() throws Exception {
		mockMvc.perform(post("/api/v1/auth/login")
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(
								new LoginRequest("missing-user", "wrong-password"))))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.error", is("FORBIDDEN")));

		mockMvc.perform(post("/api/v1/auth/logout"))
				.andExpect(status().isForbidden())
				.andExpect(jsonPath("$.error", is("FORBIDDEN")));
	}

	@Test
	void registrationValidationAndLoginFailuresReturnClearErrors() throws Exception {
		RegisterRequest invalidRegistration = new RegisterRequest(
				"ab",
				"not-an-email",
				"short");

		mockMvc.perform(post("/api/v1/auth/register")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(invalidRegistration)))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error", is("VALIDATION_FAILED")));

		mockMvc.perform(post("/api/v1/auth/login")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(
								new LoginRequest("missing-user", "wrong-password"))))
				.andExpect(status().isUnauthorized())
				.andExpect(jsonPath("$.error", is("INVALID_CREDENTIALS")));
	}

	@Test
	void duplicateRegistrationReturnsConflictAndLongUtf8PasswordsAreRejected() throws Exception {
		String username = "duplicate" + UUID.randomUUID().toString().replace("-", "");
		RegisterRequest registration = new RegisterRequest(
				username,
				username + "@example.com",
				"secure-password-123");

		mockMvc.perform(post("/api/v1/auth/register")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(registration)))
				.andExpect(status().isCreated());

		mockMvc.perform(post("/api/v1/auth/register")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(registration)))
				.andExpect(status().isConflict())
				.andExpect(jsonPath("$.error", is("ACCOUNT_CONFLICT")));

		String longUtf8Password = "é".repeat(37);
		RegisterRequest longPasswordRegistration = new RegisterRequest(
				"utf8" + UUID.randomUUID().toString().replace("-", ""),
				"utf8-" + UUID.randomUUID() + "@example.com",
				longUtf8Password);

		mockMvc.perform(post("/api/v1/auth/register")
						.with(csrf())
						.contentType(MediaType.APPLICATION_JSON)
						.content(objectMapper.writeValueAsString(longPasswordRegistration)))
				.andExpect(status().isBadRequest())
				.andExpect(jsonPath("$.error", is("VALIDATION_FAILED")));
	}
}
