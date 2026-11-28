-- =====================================================================
-- Cloud Security Monitor - Database and User Setup Template
-- =====================================================================
-- Run this script as MySQL root user or administrative DBA.
-- Replace 'change_this_password' with a secure local password.
-- =====================================================================

CREATE DATABASE IF NOT EXISTS cloudsec_monitor
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

CREATE USER IF NOT EXISTS 'cloudsec_user'@'localhost' IDENTIFIED BY 'change_this_password';

GRANT ALL PRIVILEGES ON cloudsec_monitor.* TO 'cloudsec_user'@'localhost';

FLUSH PRIVILEGES;
