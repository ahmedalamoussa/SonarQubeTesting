package com.demo.servlet;

import com.demo.dao.UserDao;
import com.demo.util.DatabaseConfig;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import java.io.IOException;
import java.io.PrintWriter;

/**
 * Servlet de login avec multiples failles de sécurité.
 */
@WebServlet("/login")
public class LoginServlet extends HttpServlet {

    private final UserDao userDao = new UserDao();

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {

        String error = req.getParameter("error");

        resp.setContentType("text/html;charset=UTF-8");
        PrintWriter out = resp.getWriter();

        // 🔴 FAILLE XSS (CWE-79) : paramètre "error" reflété sans encodage (Sonar: S5131)
        out.println("<html><body>");
        out.println("<h2>Login</h2>");
        if (error != null) {
            out.println("<p style='color:red'>" + error + "</p>"); // 🔴 XSS reflected
        }
        out.println("<form method='post' action='/login'>");
        out.println("  Username: <input type='text' name='username'/><br/>");
        out.println("  Password: <input type='password' name='password'/><br/>");
        out.println("  <input type='submit' value='Login'/>");
        out.println("</form></body></html>");
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {

        String username = req.getParameter("username");
        String password = req.getParameter("password");

        // 🔴 FAILLE : Pas de validation des entrées nulles
        boolean authenticated = userDao.login(username, password);

        if (authenticated) {
            HttpSession session = req.getSession(true);
            session.setAttribute("username", username); // 🔴 FAILLE : pas de session fixation protection
            // 🔴 FAILLE : session timeout non défini (S5527 style)
            resp.sendRedirect("/dashboard");
        } else {
            // 🔴 FAILLE XSS : username reflété dans l'URL sans encodage
            resp.sendRedirect("/login?error=Invalid credentials for user: " + username); // 🔴 S5131
        }
    }
}
