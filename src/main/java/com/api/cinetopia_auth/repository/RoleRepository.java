package com.api.cinetopia_auth.repository;

import com.api.cinetopia_auth.models.Roles;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface RoleRepository extends JpaRepository<Roles, Long> {
    @Query("select r from Roles r where r.role_name = :name")
    Optional<Roles> findRolesByRoleName(String name);
}