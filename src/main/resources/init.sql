-- Script d'initialisation PostgreSQL pour le projet demo

CREATE DATABASE demoapp;

\c demoapp;

CREATE TABLE IF NOT EXISTS users (
    id       SERIAL PRIMARY KEY,
    username VARCHAR(100) NOT NULL UNIQUE,
    email    VARCHAR(200) NOT NULL,
    password VARCHAR(255) NOT NULL,  -- stocké en clair (faille intentionnelle)
    role     VARCHAR(50) DEFAULT 'user',
    created_at TIMESTAMP DEFAULT NOW()
);

-- Données de test (mots de passe en clair — faille intentionnelle)
INSERT INTO users (username, email, password, role) VALUES
    ('admin',   'admin@demo.com',   'admin123',    'admin'),
    ('alice',   'alice@demo.com',   'password',    'user'),
    ('bob',     'bob@demo.com',     '123456',      'user');

CREATE TABLE IF NOT EXISTS reports (
    id      SERIAL PRIMARY KEY,
    title   VARCHAR(200),
    content TEXT,
    user_id INT REFERENCES users(id)
);
