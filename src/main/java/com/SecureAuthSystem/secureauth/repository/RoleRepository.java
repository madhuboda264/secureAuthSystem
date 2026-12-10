package com.SecureAuthSystem.secureauth.repository;

import java.util.Optional;

import com.SecureAuthSystem.secureauth.entity.Role;
import com.SecureAuthSystem.secureauth.entity.RoleName;
import org.springframework.data.jpa.repository.JpaRepository;

public interface RoleRepository extends JpaRepository<Role, Long> {

	Optional<Role> findByName(RoleName name);
}
