package com.SecureAuthSystem.secureauth.service;

import com.SecureAuthSystem.secureauth.entity.Role;
import com.SecureAuthSystem.secureauth.entity.RoleName;
import com.SecureAuthSystem.secureauth.repository.RoleRepository;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RoleInitializer {

	@Bean
	ApplicationRunner initializeRoles(RoleRepository roleRepository) {
		return arguments -> {
			for (RoleName roleName : RoleName.values()) {
				if (roleRepository.findByName(roleName).isEmpty()) {
					roleRepository.save(new Role(roleName));
				}
			}
		};
	}
}
