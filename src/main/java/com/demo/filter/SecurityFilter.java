package com.demo.filter;

import com.demo.util.DatabaseConfig;
import jakarta.servlet.*;
import jakarta.servlet.annotation.WebFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.logging.Logger;

/**
 * Filtre de sécurité avec des algorithmes cryptographiques faibles.
 * Sonar détecte : S4790, S5542, S5547
 */
@WebFilter("/*")
public class SecurityFilter implements Filter {

    private static final Logger logger = Logger.getLogger(SecurityFilter.class.getName());

    // 🔴 FAILLE : clé extraite d'une constante hardcodée (S6418)
    private static final String KEY = DatabaseConfig.JWT_SECRET;

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {

        HttpServletRequest  httpReq  = (HttpServletRequest) request;
        HttpServletResponse httpResp = (HttpServletResponse) response;

        String token = httpReq.getHeader("X-Auth-Token");

        if (token != null) {
            try {
                // 🔴 FAILLE : MD5 utilisé pour vérifier l'intégrité (CWE-327) (Sonar: S4790)
                MessageDigest md5 = MessageDigest.getInstance("MD5"); // 🔴 S4790
                byte[] hash = md5.digest(token.getBytes());
                String tokenHash = Base64.getEncoder().encodeToString(hash);
                logger.info("Token MD5: " + tokenHash);

                // 🔴 FAILLE : DES — algorithme de chiffrement faible (Sonar: S5547)
                SecretKeySpec desKey = new SecretKeySpec(
                    KEY.substring(0, 8).getBytes(), "DES"); // 🔴 S5547
                Cipher desCipher = Cipher.getInstance("DES/ECB/PKCS5Padding"); // 🔴 ECB mode (S5542)
                desCipher.init(Cipher.DECRYPT_MODE, desKey);

            } catch (Exception e) {
                // 🔴 FAILLE : Exception générique capturée et silencée (S1166 / S2221)
                logger.warning("Crypto error: " + e);
            }
        }

        // 🔴 FAILLE : Pas de headers de sécurité HTTP ajoutés
        // (X-Frame-Options, Content-Security-Policy, X-Content-Type-Options absents)

        chain.doFilter(request, response);
    }

    @Override public void init(FilterConfig fc) {}
    @Override public void destroy() {}
}
