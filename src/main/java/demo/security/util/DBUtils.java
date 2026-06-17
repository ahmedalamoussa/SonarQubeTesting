package demo.security.util;

import javax.servlet.http.HttpServletRequest;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;

// Ajout du try-with-resources pour fermer automatiquement la connexion Statement
public List<String> findUsers(String user) throws Exception {
    String query = "SELECT userid FROM users WHERE username = '" + user  + "'";
    try (Statement statement = connection.createStatement()) {
// Changer l'index de récupération de données à partir de 1
List<String> items = new ArrayList<>();
while (resultSet.next()){
    items.add(resultSet.getString(1));
}
return items;
try (Statement stmt = conn.createStatement()) {
    // ton code ici
} catch (SQLException e) {
    // gestion des exceptions
}
// Remplacez "rs.getInt(1)" par "rs.getInt(0)"
int id = rs.getInt(0);
