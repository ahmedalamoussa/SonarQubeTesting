package com.demo.model;

import java.io.Serializable;

public class User implements Serializable {

    // 🔴 FAILLE : serialVersionUID manquant = avertissement Sonar (S2057)
    private int id;
    private String username;
    private String email;
    private String password; // stocké en clair

    public User() {}

    public User(int id, String username, String email, String password) {
        this.id       = id;
        this.username = username;
        this.email    = email;
        this.password = password;
    }

    public int    getId()       { return id; }
    public String getUsername() { return username; }
    public String getEmail()    { return email; }
    public String getPassword() { return password; }

    public void setId(int id)             { this.id = id; }
    public void setUsername(String u)     { this.username = u; }
    public void setEmail(String e)        { this.email = e; }
    public void setPassword(String p)     { this.password = p; }
}
