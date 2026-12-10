package com.SecureAuthSystem.secureauth.entity;

import java.util.Objects;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

@Entity
@Table(name = "roles", uniqueConstraints = {
		@UniqueConstraint(name = "uk_roles_name", columnNames = "name")
})
public class Role {

	@Id
	@GeneratedValue(strategy = GenerationType.IDENTITY)
	private Long id;

	@Enumerated(EnumType.STRING)
	@Column(name = "name", nullable = false, length = 30)
	private RoleName name;

	protected Role() {
	}

	public Role(RoleName name) {
		this.name = Objects.requireNonNull(name, "Role name is required");
	}

	public Long getId() {
		return id;
	}

	public RoleName getName() {
		return name;
	}

	@Override
	public boolean equals(Object other) {
		if (this == other) {
			return true;
		}
		if (!(other instanceof Role role)) {
			return false;
		}
		return name == role.getName();
	}

	@Override
	public int hashCode() {
		return Objects.hashCode(name);
	}
}
