package com.demo.servlet;

import com.demo.dao.UserDao;
import com.demo.model.User;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.List;
import java.util.Random;

/**
 * Servlet de recherche — XSS, Path Traversal, Random non sécurisé.
 */
@WebServlet("/search")
public class SearchServlet extends HttpServlet {

    private final UserDao userDao = new UserDao();

    // 🔴 FAILLE : java.util.Random non cryptographiquement sûr pour générer des tokens (Sonar: S2245)
    private final Random random = new Random();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {

        String keyword = req.getParameter("q");
        String filename = req.getParameter("file");

        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();

        // ─── Path Traversal ──────────────────────────────────────────────
        if (filename != null) {
            // 🔴 FAILLE Path Traversal (CWE-22) : lecture de fichier sans validation (Sonar: S2083)
            String basePath = "/var/app/reports/";
            File file = new File(basePath + filename); // 🔴 S2083 — Path Traversal
            try {
                String content = new String(Files.readAllBytes(file.toPath()));
                out.println("<pre>" + content + "</pre>"); // 🔴 XSS en plus
            } catch (IOException e) {
                out.println("File not found: " + filename); // 🔴 info-leak
            }
            return;
        }

        // ─── XSS + SQL Injection via recherche ───────────────────────────
        out.println("<html><body><h2>Résultats de recherche</h2>");

        if (keyword != null) {
            // 🔴 FAILLE XSS : keyword affiché sans encodage (Sonar: S5131)
            out.println("<p>Résultats pour : <b>" + keyword + "</b></p>"); // 🔴 XSS

            // SQL Injection effectuée dans le DAO
            List<User> users = userDao.searchUsers(keyword);

            out.println("<ul>");
            for (User u : users) {
                // 🔴 FAILLE XSS : données DB réaffichées sans encodage (Stored XSS)
                out.println("<li>" + u.getUsername() + " — " + u.getEmail() + "</li>");
            }
            out.println("</ul>");
        }

        // 🔴 FAILLE : génération de token avec Random (pas SecureRandom) (S2245)
        int token = random.nextInt(100000);
        out.println("<p>Session token: " + token + "</p>");

        out.println("</body></html>");
    }
}
