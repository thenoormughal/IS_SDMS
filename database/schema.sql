
-- Secure Document Management System
-- CS3002 Information Security
-- Database Schema

CREATE DATABASE IF NOT EXISTS sdms_db
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE sdms_db;

-- 1. Users Table

CREATE TABLE IF NOT EXISTS users (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    system_role ENUM('admin', 'user')
        NOT NULL DEFAULT 'user',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6)
) ENGINE=InnoDB;


-- 2. Documents Table

CREATE TABLE IF NOT EXISTS documents (
    id CHAR(36) PRIMARY KEY,
    owner_id INT UNSIGNED NOT NULL,
    original_filename VARCHAR(255) NOT NULL,
    storage_name VARCHAR(255) NOT NULL UNIQUE,
    mime_type VARCHAR(150) NOT NULL,
    file_size BIGINT UNSIGNED NOT NULL,

    wrapped_dek VARBINARY(40) NOT NULL,
    nonce BINARY(12) NOT NULL,
    ciphertext_hash CHAR(64) NOT NULL,

    version INT UNSIGNED NOT NULL DEFAULT 1,
    created_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6),
    updated_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6)
        ON UPDATE CURRENT_TIMESTAMP(6),

    FOREIGN KEY (owner_id)
        REFERENCES users(id)
        ON DELETE RESTRICT

) ENGINE=InnoDB;


-- 3. Document Permissions Table

CREATE TABLE IF NOT EXISTS document_permissions (
    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    document_id CHAR(36) NOT NULL,
    user_id INT UNSIGNED NOT NULL,

    permission_role ENUM('editor', 'viewer')
        NOT NULL DEFAULT 'viewer',

    granted_by INT UNSIGNED NOT NULL,
    granted_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6),

    UNIQUE KEY unique_permission (
        document_id, user_id
    ),

    FOREIGN KEY (document_id)
        REFERENCES documents(id)
        ON DELETE CASCADE,

    FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE,

    FOREIGN KEY (granted_by)
        REFERENCES users(id)
        ON DELETE RESTRICT

) ENGINE=InnoDB;


-- 4. User Sessions Table

CREATE TABLE IF NOT EXISTS user_sessions (
    token_hash CHAR(64) PRIMARY KEY,
    user_id INT UNSIGNED NOT NULL,
    created_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6),
    expires_at DATETIME(6) NOT NULL,

    INDEX idx_session_expiry (expires_at),

    FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE

) ENGINE=InnoDB;


-- 5. Security Audit Logs Table

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,

    actor_id INT UNSIGNED NULL,
    actor_username VARCHAR(100) NULL,
    action VARCHAR(100) NOT NULL,
    target_id VARCHAR(100) NULL,

    outcome ENUM(
        'SUCCESS',
        'DENIED',
        'FAILED',
        'TAMPER_ALERT'
    ) NOT NULL,

    ip_address VARCHAR(45) NULL,
    details TEXT NULL,

    created_at DATETIME(6)
        DEFAULT CURRENT_TIMESTAMP(6),

    prev_hash CHAR(64) NOT NULL,
    current_hash CHAR(64) NOT NULL,

    INDEX idx_audit_actor (actor_id),
    INDEX idx_audit_action (action),
    INDEX idx_audit_time (created_at)

) ENGINE=InnoDB;
