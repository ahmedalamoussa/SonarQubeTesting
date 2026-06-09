# 🔍 Vulnerable JEE App — Guide SonarQube

Projet Java EE intentionnellement vulnérable pour démonstration d'analyse SonarQube.
Stack : **Java 21 + Jakarta EE 10 + PostgreSQL + Maven**

---

## 📋 Failles intégrées (détectables par SonarQube)

| Faille | CWE | Règle Sonar | Fichier |
|---|---|---|---|
| Credentials hardcodés | CWE-798 | S2068, S6418 | `DatabaseConfig.java` |
| SQL Injection | CWE-89 | S2077 | `UserDao.java` |
| XSS Reflected | CWE-79 | S5131 | `LoginServlet.java`, `SearchServlet.java` |
| XSS Stored | CWE-79 | S5131 | `SearchServlet.java` |
| Command Injection (OS) | CWE-78 | S4721 | `AdminServlet.java` |
| Path Traversal | CWE-22 | S2083 | `SearchServlet.java` |
| MD5 (crypto faible) | CWE-327 | S4790 | `SecurityFilter.java` |
| DES (algo faible) | CWE-327 | S5547 | `SecurityFilter.java` |
| Mode ECB (IV absent) | CWE-327 | S5542 | `SecurityFilter.java` |
| Random non sécurisé | CWE-330 | S2245 | `SearchServlet.java` |
| Exception silencée | — | S1166, S2221 | `UserDao.java` |
| Mot de passe en clair | CWE-312 | S5344 | `UserDao.java` |
| CSRF absent | CWE-352 | S4502 | `AdminServlet.java` |
| Session timeout long | — | — | `web.xml` |

---

## 🚀 Étape 1 — Prérequis

- Java 21 (JAVA_HOME configuré)
- Maven 3.9+
- PostgreSQL 15+
- IntelliJ IDEA
- Docker (recommandé pour SonarQube)

---

## 🐘 Étape 2 — Base de données PostgreSQL

```bash
# Se connecter à PostgreSQL
psql -U postgres

# Exécuter le script d'init
\i src/main/resources/init.sql
```

---

## 🐳 Étape 3 — Lancer SonarQube avec Docker

```bash
docker run -d \
  --name sonarqube \
  -p 9000:9000 \
  sonarqube:community

# Attendre ~1 minute, puis ouvrir : http://localhost:9000
# Login par défaut : admin / admin
```

---

## 🔑 Étape 4 — Créer un token SonarQube

1. Aller sur **http://localhost:9000**
2. Se connecter (`admin` / `admin`)
3. Menu **Mon compte** → **Security** → **Generate Token**
4. Copier le token généré

---

## ⚙️ Étape 5 — Configurer le projet

Dans `pom.xml`, remplacer :
```xml
<sonar.token>VOTRE_TOKEN_SONARQUBE</sonar.token>
```
par votre token réel.

---

## 🔨 Étape 6 — Compiler et analyser

```bash
# Compiler le projet
mvn clean compile

# Lancer l'analyse SonarQube
mvn sonar:sonar

# Ou en une commande
mvn clean compile sonar:sonar \
  -Dsonar.token=VOTRE_TOKEN_ICI
```

---

## 📊 Étape 7 — Voir les résultats

Ouvrir **http://localhost:9000/dashboard?id=vulnerable-jee-app**

Vous devriez voir :
- 🔴 **Security Hotspots** : SQL Injection, XSS, Command Injection, Path Traversal
- 🔴 **Vulnerabilities** : Crypto faible, credentials hardcodés
- 🟠 **Code Smells** : printStackTrace, exceptions silencées, Random non sécurisé

---

## 💡 Déploiement optionnel (Tomcat 10)

```bash
# Packager en WAR
mvn clean package

# Copier dans Tomcat
cp target/vulnerable-jee-app-1.0-SNAPSHOT.war $TOMCAT_HOME/webapps/
```

---

## ⚠️ AVERTISSEMENT

Ce projet est **volontairement vulnérable** à des fins pédagogiques.
**Ne jamais déployer en production ni sur un serveur exposé à Internet.**
