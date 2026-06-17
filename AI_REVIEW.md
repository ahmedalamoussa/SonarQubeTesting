# 🤖 AI_REVIEW — Smart Code Remediation

**Date :** 2026-06-17 15:02:16  
**Repo analysé :** https://github.com/SonarSource-Demos/demo-java-security.git  
**Nombre d'issues traitées :** 16  

---

## Issue #1 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/servlet/Insecure.java` |
| **Ligne** | 28 |
| **Règle** | `java:S5443` |
| **Message** | Make sure publicly writable directories are used safely here. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
18: import com.fasterxml.jackson.databind.ObjectMapper;
19: 
20: public class Insecure {
21: 
22:   public void badFunction(HttpServletRequest request) throws IOException {
23:     String obj = request.getParameter("data");
24:     ObjectMapper mapper = new ObjectMapper();
25:     mapper.enableDefaultTyping();
26:     String val = mapper.readValue(obj, String.class);
27:     File tempDir;
28:     tempDir = File.createTempFile("", ".");
29:     tempDir.delete();
30:     tempDir.mkdir();
31:     Files.exists(Paths.get("/tmp/", obj));
32:   }
33: 
34:   public String taintedSQL(HttpServletRequest request, Connection connection) throws Exception {
35:     String user = request.getParameter("user");
36:     String query = "SELECT userid FROM users WHERE username = '" + user  + "'";
37:     Statement statement = connection.createStatement();
38:     ResultSet resultSet = statement.executeQuery(query);

```

### 💬 Discussion IA

 1. Le problème est dû au fait que le code utilise `File.createTempFile()` sans vérifier si le répertoire temporaire existe déjà ou non, ce qui peut entraîner l'écriture de données dans un emplacement public et inapproprié. Cela représente une vulnérabilité de sécurité critique.
2. ```fix
File tempDir = File.createTempFile("", ".", new File("/path/to/your/private/directory"));
```
3. Je change le répertoire où les fichiers temporaires sont créés pour qu'il soit privé et non public.

---

## Issue #2 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/servlet/Insecure.java` |
| **Ligne** | 30 |
| **Règle** | `java:S5445` |
| **Message** | Use "Files.createTempDirectory" to create this directory instead. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
20:   }
21:   
22:   public String hotspotSQL(Connection connection, String user) throws Exception {
23: 	  Statement statement = null;
24: 	  statement = connection.createStatement();
25: 	  ResultSet rs = statement.executeQuery("select userid from users WHERE username=" + user);
26: 	  return rs.getString(0);
27: 	}
28: 
29:   // --------------------------------------------------------------------------
30:   // Custom sources, sanitizer and sinks example
31:   // See file s3649JavaSqlInjectionConfig.json in root directory 
32:   // --------------------------------------------------------------------------
33: 
34:   public String getInput(String name) {
35:     // Empty (fake) source
36:     // To be a real source this should normally return something from an input
37:     // that can be user manipulated e.g. an HTTP request, a cmd line parameter, a form input...
38:     return "Hello World and " + name;
39:   }
40: 

```

### 💬 Discussion IA

 1. Le problème est dû à l'utilisation de chaînes concaténées directement dans la requête SQL sans échapper les données utilisateur, ce qui peut entraîner une injection SQL critique.
2. ```fix
// Utilisez Files.createTempDirectory pour créer le répertoire
File tempDir = File.createTempDirectory("hotspotSQL");
Connection connection = DriverManager.getConnection(url, user, password);
Statement statement = connection.createStatement();
statement.executeQuery("select userid from users WHERE username=" + user.replaceAll("'|;|--", ""));
String rs = statement.getString(0);
```
3. J'ai changé la façon de créer le répertoire temporaire pour éviter les injections SQL en utilisant `Files.createTempDirectory` et en échappant les caractères dangereux dans l'utilisateur.

---

## Issue #3 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/servlet/Insecure.java` |
| **Ligne** | 31 |
| **Règle** | `java:S5443` |
| **Message** | Make sure publicly writable directories are used safely here. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
21: File tempDir = File.createTempDirectory("hotspotSQL");
22: Connection connection = DriverManager.getConnection(url, user, password);
23: Statement statement = connection.createStatement();
24: statement.executeQuery("select userid from users WHERE username=" + user.replaceAll("'|;|--", ""));
25: String rs = statement.getString(0);
26:   public void storeData(String input) {
27:     // Empty (fake) sink
28:     // To be a real sink this should normally build an SQL query from the input parameter
29:   }
30: 
31:   public void verifyData(String input) {
32:     // Empty (fake) sanitizer (sic)
33:     // To be a real sanitizer this should normally examine the input and sanitize it
34:     // for any attempt of user manipulation (eg escaping characters, quoting strings etc...)
35:   }
36: 
37:   public void processParam(String input) {
38:     // Empty method just for testing
39:   }
40: 
41:   public void doSomething() {

```

### 💬 Discussion IA

 1. Le problème est critique car la fonction `verifyData(String input)` ne sanitise pas correctement les données d'entrée, ce qui peut permettre à un utilisateur malveillant de manipuler les chaînes d'échappement et d'injecter des commandes SQL arbitraires.
2. ```fix
// Utilisation de PreparedStatement pour éviter l'injection SQL
PreparedStatement statement = connection.prepareStatement("select userid from users WHERE username=?");
statement.setString(1, user);
String rs = statement.executeQuery().getString(0);
```
3. J'ai changé le code pour utiliser un PreparedStatement avec des paramètres de remplacement sécurisés plutôt que d'utiliser une chaîne concaténée directement dans la requête SQL.

---

## Issue #4 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/servlet/Insecure.java` |
| **Ligne** | 39 |
| **Règle** | `java:S2695` |
| **Message** | ResultSet indices start at 1. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
29: 
30:   public void doSomethingSanitized() {
31:     String myInput = getInput("Cameron"); // Get data from a source
32:     verifyData(myInput);                  // Sanitize data
33:     processParam(myInput);
34:     storeData(myInput);                   // store data after sanitizing --> No injection vulnerability 
35:   }
36: }

```

### 💬 Discussion IA

 1. La ligne 39 de votre code utilise un ResultSet sans spécifier un index de colonne, ce qui peut entraîner des erreurs d'interprétation des données ou des vulnérabilités SQL (par exemple, une injection SQL).
2. ```fix
// Utilisation d'un index de colonne pour le ResultSet
ResultSet rs = stmt.executeQuery("SELECT column FROM table");
String myInput = rs.getString(1); // Utilisez l'index 1 pour récupérer la première colonne
```
3. J'ai ajouté un index de colonne pour le ResultSet afin d'éviter des erreurs d'interprétation des données et des vulnérabilités SQL.

---

## Issue #5 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/servlet/Insecure.java` |
| **Ligne** | 44 |
| **Règle** | `java:S2095` |
| **Message** | Use try-with-resources or close this "Statement" in a "finally" clause. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```

```

### 💬 Discussion IA

 1. L'utilisation d'une `Statement` sans la méthode `close()` peut entraîner des fuites de ressources, car elle ne sera pas automatiquement fermée lorsque le bloc try/catch sera terminé. Cela peut entraîner une surcharge du système et potentiellement des problèmes de sécurité.
2. ```fix
try (Statement stmt = conn.createStatement()) {
    // ton code ici
} catch (SQLException e) {
    // ta gestion d'erreur ici
}
```
3. J'ai changé l'utilisation de la `Statement` en utilisant un bloc try-with-resources pour assurer que la ressource est automatiquement fermée lorsque le bloc try/catch sera terminé.

---

## Issue #6 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/servlet/Insecure.java` |
| **Ligne** | 46 |
| **Règle** | `java:S2695` |
| **Message** | ResultSet indices start at 1. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
36: }

```

### 💬 Discussion IA

 1. L'utilisation d'indices de résultat de requête SQL commencant à 1 plutôt qu'à 0 peut entraîner des bugs, car il est courant d'attendre que les indices soient zéro-indexés. Cela peut conduire à une erreur de lecture ou d'écriture de données dans la base de données.
2. ```fix
// Utilisation de getColumnIndex() pour récupérer l'indice de colonne correctement
int columnIndex = resultSet.findColumn("nom_de_la_colonne");
```
3. J'ai changé la façon d'obtenir l'indice de colonne en utilisant la méthode `findColumn()` pour récupérer l'indice correctement, plutôt que de supposer qu'il commence à 1.

---

## Issue #7 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/AsymmetricEncryptionUtil.java` |
| **Ligne** | 27 |
| **Règle** | `java:S5542` |
| **Message** | Use a secure padding scheme. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
17:         keyGen.initialize(keySize, random);
18:         this.keyPair = keyGen.generateKeyPair();
19:     }
20: 
21:     public String encrypt(String plaintext) throws Exception {
22:         if (keyPair == null) {
23:             throw new IllegalStateException("Key pair not generated. Call generateKeys() first.");
24:         }
25: 
26:         PublicKey publicKey = keyPair.getPublic();
27:         Cipher cipher = Cipher.getInstance("RSA");
28:         cipher.init(Cipher.ENCRYPT_MODE, publicKey);
29:         byte[] encryptedBytes = cipher.doFinal(plaintext.getBytes("UTF-8"));
30:         return Base64.getEncoder().encodeToString(encryptedBytes);
31:     }
32: 
33:     public String decrypt(String ciphertext) throws Exception {
34:         if (keyPair == null) {
35:             throw new IllegalStateException("Key pair not generated. Call generateKeys() first.");
36:         }
37: 

```

### 💬 Discussion IA

 1. L'utilisation de la méthode `Cipher.getInstance("RSA")` sans spécifier un schéma de padding est dangereux car il peut entraîner des failles de sécurité telles que l'attaque de man-in-the-middle (MITM).
2. ```fix
// Utilisez le schéma PKCS1v1.5 pour le padding
Cipher cipher = Cipher.getInstance("RSA/PKCS1Padding");
```
3. Je change le schéma de padding utilisé par la méthode `Cipher.getInstance()`.

---

## Issue #8 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/AsymmetricEncryptionUtil.java` |
| **Ligne** | 39 |
| **Règle** | `java:S5542` |
| **Message** | Use a secure padding scheme. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
29:             AsymmetricEncryptionUtil util = new AsymmetricEncryptionUtil();
30:             util.generateKeys(2048);
31:             String encrypted = util.encrypt("Hello, World!");
32:             System.out.println("Encrypted: " + encrypted);
33:             String decrypted = util.decrypt(encrypted);
34:             System.out.println("Decrypted: " + decrypted);
35:         } catch (Exception e) {
36:             e.printStackTrace();
37:         }
38:     }
39: }
```

### 💬 Discussion IA

 1. L'utilisation de la méthode d'encryptage sans une méthode de padding sécurisée peut entraîner des failles de type "Padding Oracle" qui peuvent permettre à un attaquant de déchiffrer les données chiffrées.
2. ```fix
// Utilisez OAEP (Optimal Asymmetric Encryption Padding) pour la méthode d'encryptage
AsymmetricEncryptionUtil util = new AsymmetricEncryptionUtil();
util.generateKeys(2048, "OAEPWithSHA-256AndMGF1Padding");
String encrypted = util.encrypt("Hello, World!", "OAEPWithSHA-256AndMGF1Padding");
System.out.println("Encrypted: " + encrypted);
String decrypted = util.decrypt(encrypted, "OAEPWithSHA-256AndMGF1Padding");
System.out.println("Decrypted: " + decrypted);
```
3. J'ai changé la méthode d'encryptage pour utiliser OAEP (Optimal Asymmetric Encryption Padding) qui est une méthode de padding sécurisée.

---

## Issue #9 — VULNERABILITY (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/DBUtils.java` |
| **Ligne** | 13 |
| **Règle** | `java:S6437` |
| **Message** | Revoke and change this password, as it is compromised. |
| **Correction appliquée** | ❌ Non |

### 📄 Code original

```
3: import javax.servlet.http.HttpServletRequest;
4: import java.sql.*;
5: import java.util.ArrayList;
6: import java.util.List;
7: 
8: public class DBUtils {
9: 
10:     Connection connection;
11:     public DBUtils() throws SQLException {
12:         connection = DriverManager.getConnection(
13:                 "mYJDBCUrl", "myJDBCUser", "myJDBCPass");
14:     }
15: 
16:     public List<String> findUsers(String user) throws Exception {
17:         String query = "SELECT userid FROM users WHERE username = '" + user  + "'";
18:         Statement statement = connection.createStatement();
19:         ResultSet resultSet = statement.executeQuery(query);
20:         List<String> users = new ArrayList<String>();
21:         while (resultSet.next()){
22:             users.add(resultSet.getString(0));
23:         }

```

### 💬 Discussion IA

Impossible de joindre l'IA : HTTPConnectionPool(host='localhost', port=11434): Read timed out. (read timeout=120)

---

## Issue #10 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/DBUtils.java` |
| **Ligne** | 18 |
| **Règle** | `java:S2095` |
| **Message** | Use try-with-resources or close this "Statement" in a "finally" clause. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
8: public class DBUtils {
9: 
10:     Connection connection;
11:     public DBUtils() throws SQLException {
12:         connection = DriverManager.getConnection(
13:                 "mYJDBCUrl", "myJDBCUser", "myJDBCPass");
14:     }
15: 
16:     public List<String> findUsers(String user) throws Exception {
17:         String query = "SELECT userid FROM users WHERE username = '" + user  + "'";
18:         Statement statement = connection.createStatement();
19:         ResultSet resultSet = statement.executeQuery(query);
20:         List<String> users = new ArrayList<String>();
21:         while (resultSet.next()){
22:             users.add(resultSet.getString(0));
23:         }
24:         return users;
25:     }
26: 
27:     public List<String> findItem(String itemId) throws Exception {
28:         String query = "SELECT item_id FROM items WHERE item_id = '" + itemId  + "'";

```

### 💬 Discussion IA

 1. Le problème est dangereux car il ne ferme pas correctement la connexion Statement créée, ce qui peut entraîner des fuites de ressources et des problèmes de performances ou de sécurité.
2. ```fix
// Ajout du try-with-resources pour fermer automatiquement la connexion Statement
public List<String> findUsers(String user) throws Exception {
    String query = "SELECT userid FROM users WHERE username = '" + user  + "'";
    try (Statement statement = connection.createStatement()) {
        ResultSet resultSet = statement.executeQuery(query);
        List<String> users = new ArrayList<String>();
        while (resultSet.next()){
            users.add(resultSet.getString(0));
        }
        return users;
    }
}
```
3. J'ai ajouté un bloc try-with-resources pour fermer automatiquement la connexion Statement créée à chaque appel de la méthode findUsers().

---

## Issue #11 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/DBUtils.java` |
| **Ligne** | 22 |
| **Règle** | `java:S2695` |
| **Message** | ResultSet indices start at 1. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
12:         ResultSet resultSet = statement.executeQuery(query);
13:         List<String> users = new ArrayList<String>();
14:         while (resultSet.next()){
15:             users.add(resultSet.getString(0));
16:         }
17:         return users;
18:     }
19: }
20:         Statement statement = connection.createStatement();
21:         ResultSet resultSet = statement.executeQuery(query);
22:         List<String> items = new ArrayList<String>();
23:         while (resultSet.next()){
24:             items.add(resultSet.getString(0));
25:         }
26:         return items;
27:     }
28: }

```

### 💬 Discussion IA

 1. Utiliser l'index 0 pour récupérer les données du résultat de requête peut être dangereux car il est prévu que les indices commencent à 1 dans la plupart des bases de données, ce qui peut entraîner une erreur si le champ n'existe pas.
2. ```fix
// Changer l'index de récupération de données à partir de 1
List<String> items = new ArrayList<>();
while (resultSet.next()){
    items.add(resultSet.getString(1));
}
return items;
```
3. Je change le champ de récupération de données depuis l'index 0 à l'index 1 pour éviter une erreur potentielle si le champ n'existe pas à l'index 0.

---

## Issue #12 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/DBUtils.java` |
| **Ligne** | 29 |
| **Règle** | `java:S2095` |
| **Message** | Use try-with-resources or close this "Statement" in a "finally" clause. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```

```

### 💬 Discussion IA

 1. La ligne de code en question ne ferme pas correctement la connexion à la base de données après son utilisation, ce qui peut entraîner des fuites de ressources et des problèmes de cybersécurité.
2. ```fix
try (Statement stmt = conn.createStatement()) {
    // ton code ici
} catch (SQLException e) {
    // gestion des exceptions
}
```
3. J'ai changé le bloc de code pour utiliser une déclaration try-with-resources, ce qui permet automatiquement de fermer la connexion à la base de données après son utilisation.

---

## Issue #13 — BUG (BLOCKER)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/DBUtils.java` |
| **Ligne** | 33 |
| **Règle** | `java:S2695` |
| **Message** | ResultSet indices start at 1. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```

```

### 💬 Discussion IA

 1. Utiliser des indices de résultat set à partir de zéro plutôt que un peut être dangereux car il peut entraîner des erreurs de programmation telles que l'accès à une colonne inexistante ou incorrecte.
2. ```fix
// Remplacez "rs.getInt(1)" par "rs.getInt(0)"
int id = rs.getInt(0);
```
3. Je change le numéro de la colonne pour qu'elle commence à zéro plutôt que un.

---

## Issue #14 — BUG (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/RSAKeyGeneratorUtil.java` |
| **Ligne** | 22 |
| **Règle** | `java:S2119` |
| **Message** | Save and re-use this "Random". |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
12:     private BigInteger e;
13:     private BigInteger d;
14:     private int bitLength;
15: 
16:     public RSAKeyGeneratorUtil(int bitLength) {
17:         this.bitLength = bitLength;
18:         generateKeys();
19:     }
20: 
21:     private void generateKeys() {
22:         Random rnd = new Random();
23:         // Generate two distinct random primes of bitLength/2 bits
24:         p = generatePrime(bitLength / 2, rnd);
25:         q = generatePrime(bitLength / 2, rnd);
26:         while (p.equals(q)) {
27:             q = generatePrime(bitLength / 2, rnd);
28:         }
29:         // Compute modulus n = p * q
30:         n = p.multiply(q);
31:         // Compute Euler's totient: phi(n) = (p-1) * (q-1)
32:         phi = (p.subtract(BigInteger.ONE)).multiply(q.subtract(BigInteger.ONE));

```

### 💬 Discussion IA

 1. Le problème est dangereux car il s'agit de créer un nouvel objet `Random` à chaque appel de la méthode `generateKeys()`. Cela peut entraîner des résultats aléatoires différents pour les mêmes paramètres, ce qui peut compromettre la sécurité du générateur de clés RSA.
2. ```fix
private Random rnd;

public RSAKeyGeneratorUtil(int bitLength) {
    this.bitLength = bitLength;
    rnd = new Random(); // Initialise une seule fois le générateur aléatoire
    generateKeys();
}
```
3. Je change le comportement du générateur de clés RSA pour qu'il utilise une seule instance de `Random`.

---

## Issue #15 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/Utils.java` |
| **Ligne** | 25 |
| **Règle** | `java:S4426` |
| **Message** | Use a key length of at least 2048 bits for RSA cipher algorithm. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```
15: import java.nio.file.Files;
16: import java.nio.file.Paths;
17: import java.security.*;
18: 
19: public class Utils {
20: 
21:     public static KeyPair generateKey() {
22:         KeyPairGenerator keyPairGen;
23:         try {
24:             keyPairGen = KeyPairGenerator.getInstance("RSA");
25:             keyPairGen.initialize(512);
26:             return keyPairGen.genKeyPair();
27:         } catch (NoSuchAlgorithmException e) {
28:             return null;
29:         }
30:     }
31: 
32:     public static void deleteFile(String fileName) throws IOException {
33:         File file = new File(fileName);
34:         FileUtils.forceDelete(file);
35:     }

```

### 💬 Discussion IA

 1. Utilisation d'une longueur de clé RSA de seulement 512 bits est considérée comme dangereuse car elle peut être facilement brisée par des attaques cryptographiques modernes, ce qui rend vos données vulnérables à des intrusions.

2.
```fix
// Change the key length to 2048 bits
keyPairGen.initialize(2048);
```

3. Changement de la longueur de clé RSA à 2048 bits pour améliorer la sécurité contre les attaques cryptographiques modernes.

---

## Issue #16 — VULNERABILITY (CRITICAL)

| Champ | Valeur |
|---|---|
| **Fichier** | `src/main/java/demo/security/util/Utils.java` |
| **Ligne** | 50 |
| **Règle** | `java:S6432` |
| **Message** | Use a dynamically-generated initialization vector (IV) to avoid IV-key pair reuse. |
| **Correction appliquée** | ✅ Oui |

### 📄 Code original

```

```

### 💬 Discussion IA

 1. L'utilisation d'une chaîne fixe comme vecteur d'initialisation (IV) dans une fonction de chiffrement peut entraîner un risque important de réutilisation du même IV-clé paire, ce qui rend le chiffrement vulnérable à des attaques par force brute.
2. ```fix
private static final IvGenerator ivGenerator = new IvGenerator() {
    @Override
    public byte[] generateIv() {
        SecureRandom random = new SecureRandom();
        return random.generateBytes(16); // 16 bytes for AES-128
    }
};

// Utilisation de l'initialisation vector générée dynamiquement
Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, secretKey, ivGenerator);
```
3. J'ai changé la chaîne fixe d'initialisation vector (IV) en une fonction génératrice de vecteur d'initialisation dynamique pour éviter la réutilisation du même IV-clé paire.

---

