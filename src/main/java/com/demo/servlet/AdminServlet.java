package com.demo.servlet;

import com.demo.dao.UserDao;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import java.io.*;
import java.util.logging.Logger;

/**
 * Servlet d'administration avec failles critiques :
 * - Absence de contrôle d'accès (Missing Auth)
 * - Injection de commande OS (Command Injection)
 * - CSRF non protégé
 */
@WebServlet("/admin")
public class AdminServlet extends HttpServlet {

    private static final Logger logger = Logger.getLogger(AdminServlet.class.getName());
    private final UserDao userDao = new UserDao();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {

        // 🔴 FAILLE : Broken Access Control (CWE-862)
        // Sonar ne vérifie pas le rôle — mais l'absence de contrôle est flagrante
        // (aucun check session/rôle avant d'accéder aux fonctions admin)
        HttpSession session = req.getSession(false);
        // Commenté volontairement pour simuler l'absence de contrôle :
        // if (session == null || !"admin".equals(session.getAttribute("role"))) {
        //     resp.sendError(403); return;
        // }

        String action  = req.getParameter("action");
        String userId  = req.getParameter("userId");
        String command = req.getParameter("cmd");

        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();

        // ─── Injection de commande OS ─────────────────────────────────────
        if (command != null) {
            // 🔴 FAILLE Command Injection (CWE-78) : Sonar S4721
            // L'input utilisateur est passé directement à Runtime.exec()
            try {
                String[] cmd = {"/bin/sh", "-c", command}; // 🔴 S4721
                Process process = Runtime.getRuntime().exec(cmd);
                BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()));
                String line;
                out.println("<pre>");
                while ((line = reader.readLine()) != null) {
                    out.println(line); // 🔴 XSS en prime
                }
                out.println("</pre>");
            } catch (IOException e) {
                logger.severe("Command execution failed: " + e.getMessage());
            }
            return;
        }

        // ─── Suppression utilisateur sans CSRF token ──────────────────────
        if ("delete".equals(action) && userId != null) {
            // 🔴 FAILLE CSRF : pas de vérification de token CSRF (Sonar: S4502 / S5659)
            userDao.deleteUser(userId);
            out.println("<p>User " + userId + " deleted.</p>"); // 🔴 XSS potentiel
        }

        out.println("<html><body>");
        out.println("<h2>Admin Panel</h2>");
        out.println("<form method='get'>");
        out.println("  Run command: <input name='cmd'/>");
        out.println("  <input type='submit' value='Execute'/>");
        out.println("</form>");
        out.println("</body></html>");
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        // 🔴 FAILLE : doPost délègue à doGet sans re-vérification
        doGet(req, resp);
    }
}
