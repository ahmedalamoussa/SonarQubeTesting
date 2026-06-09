package com.demo.util;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;

/**
 * FAILLE : Credentials en dur dans le code (CWE-798)
 * SonarQube détecte : "Hard-coded credentials are security-sensitive"
 */
public class DatabaseConfig {

    // 🔴 FAILLE : mot de passe hardcodé (Sonar: S2068)
    private static final String DB_URL      = "jdbc:postgresql://localhost:5432/demoapp";
    private static final String DB_USER     = "admin";
    private static final String DB_PASSWORD = "admin123";  // hardcoded password

    // 🔴 FAILLE : clé secrète JWT hardcodée (Sonar: S6418)
    public static final String JWT_SECRET = "MySuperSecretKey1234!";

    // 🔴 FAILLE : connexion sans pool, ouverte sans try-with-resources systématique
    public static Connection getConnection() throws SQLException {
        return DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
    }

    // 🔴 FAILLE : méthode utilitaire qui expose la config en clair
    public static String getConnectionInfo() {
        return "URL=" + DB_URL + " USER=" + DB_USER + " PASS=" + DB_PASSWORD;
    }
}
