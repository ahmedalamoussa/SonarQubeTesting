package com.demo.dao;

import com.demo.model.User;
import com.demo.util.DatabaseConfig;

import java.sql.*;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * DAO contenant plusieurs failles détectées par SonarQube.
 */

public class UserDao {

    private static final Logger logger = Logger.getLogger(UserDao.class.getName());

    /**
     * FAILLE 1 : SQL Injection (CWE-89)
     * Sonar rule : S2077 — "Formatting SQL queries is security-sensitive"
     * L'input utilisateur est concaténé directement dans la requête SQL.
     */
    public User findByUsername(String username) {
        // 🔴 Injection SQL : username non sanitisé
        String sql = "SELECT * FROM users WHERE username = '" + username + "'";
        try (Connection conn = DatabaseConfig.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {  // 🔴 S2077

            if (rs.next()) {
                return mapResultSet(rs);
            }
        } catch (SQLException e) {
            // 🔴 FAILLE 2 : Log de l'exception complète avec détails techniques (S2139 / S4507)
            logger.severe("SQL Error: " + e.getMessage() + " | Query: " + sql);
        }
        return null;
    }

    /**
     * FAILLE 3 : SQL Injection dans la recherche
     * Sonar rule : S2077
     */
    public List<User> searchUsers(String keyword) {
        List<User> users = new ArrayList<>();
        // 🔴 Injection SQL via keyword
        String query = "SELECT * FROM users WHERE username LIKE '%" + keyword + "%' " +
                       "OR email LIKE '%" + keyword + "%'";

        try (Connection conn = DatabaseConfig.getConnection();
             Statement stmt = conn.createStatement()) {

            ResultSet rs = stmt.executeQuery(query); // 🔴 Resource leak potentiel
            while (rs.next()) {
                users.add(mapResultSet(rs));
            }
            // 🔴 rs non fermé dans un finally ou try-with-resources (S2095)
        } catch (SQLException e) {
            e.printStackTrace(); // 🔴 FAILLE 4 : printStackTrace() en production (S2221 / S1148)
        }
        return users;
    }

    /**
     * Login vulnérable à l'injection SQL ET stocke le mot de passe en clair.
     * Sonar rule : S2077, S5344 (passwords should not be stored in plain text)
     */
    public boolean login(String username, String password) {
        // 🔴 Injection SQL : double concaténation
        String sql = "SELECT * FROM users WHERE username='" + username +
                     "' AND password='" + password + "'";

        try (Connection conn = DatabaseConfig.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) { // 🔴 S2077
            return rs.next();
        } catch (SQLException e) {
            logger.warning("Login error for user: " + username + " -> " + e.toString());
        }
        return false;
    }

    /**
     * Insertion sans PreparedStatement.
     * FAILLE 5 : SQL Injection + mot de passe en clair (S5344)
     */
    public void createUser(String username, String email, String password) {
        // 🔴 Mot de passe stocké en clair, pas de hashage
        String sql = "INSERT INTO users (username, email, password) VALUES ('"
                + username + "','" + email + "','" + password + "')"; // 🔴 S2077

        try (Connection conn = DatabaseConfig.getConnection();
             Statement stmt = conn.createStatement()) {
            stmt.executeUpdate(sql);
        } catch (SQLException e) {
            // 🔴 FAILLE 6 : exception swallowed silently (S1166)
        }
    }

    /**
     * FAILLE 7 : Suppression sans contrôle d'autorisation + Injection SQL
     */
    public void deleteUser(String userId) {
        // 🔴 Pas de vérification de rôle, injection via userId
        String sql = "DELETE FROM users WHERE id=" + userId; // 🔴 S2077
        try (Connection conn = DatabaseConfig.getConnection();
             Statement stmt = conn.createStatement()) {
            stmt.executeUpdate(sql);
        } catch (SQLException e) {
            logger.info(e.getMessage());
        }
    }

    private User mapResultSet(ResultSet rs) throws SQLException {
        return new User(
            rs.getInt("id"),
            rs.getString("username"),
            rs.getString("email"),
            rs.getString("password")
        );
    }
}
