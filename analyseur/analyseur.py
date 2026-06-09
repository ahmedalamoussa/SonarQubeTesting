import os
import time
import shutil
import subprocess
import requests
from dotenv import load_dotenv

load_dotenv()

SONAR_URL     = os.getenv("SONAR_URL")
SONAR_API_URL = f"{SONAR_URL}/api/issues/search"
PROJECT_KEY   = os.getenv("PROJECT_KEY")
SONAR_TOKEN   = os.getenv("SONAR_TOKEN")
OLLAMA_URL    = os.getenv("OLLAMA_URL")
CLONE_DIR     = "/tmp/repo_analyse"


# ─────────────────────────────────────────
# ÉTAPE 1 — Cloner le repo GitHub public
# ─────────────────────────────────────────
import stat

def remove_readonly(func, path, excinfo):
    os.chmod(path, stat.S_IWRITE)
    func(path)

def cloner_repo(github_url: str):
    if os.path.exists(CLONE_DIR):
        print(f"Nettoyage du répertoire existant : {CLONE_DIR}")
        shutil.rmtree(CLONE_DIR, onexc=remove_readonly)

    print(f"Clonage du repo : {github_url}")
    result = subprocess.run(
        ["git", "clone", github_url, CLONE_DIR],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        raise RuntimeError(f"Échec du clone : {result.stderr}")
    print("Clone réussi.")

# ─────────────────────────────────────────
# ÉTAPE 2 — Détecter le type de projet
# ─────────────────────────────────────────
def detecter_type_projet() -> str:
    fichiers = os.listdir(CLONE_DIR)
    if "pom.xml" in fichiers:
        return "maven"
    if "build.gradle" in fichiers or "build.gradle.kts" in fichiers:
        return "gradle"
    if "package.json" in fichiers:
        return "javascript"
    for root, dirs, files in os.walk(CLONE_DIR):
        if any(f.endswith(".java") for f in files):
            return "java-plain"
    return "inconnu"

# ─────────────────────────────────────────
# ÉTAPE 3 — Scanner avec SonarQube (Docker)
# ─────────────────────────────────────────
def scanner_projet(type_projet: str):
    print(f"Type de projet détecté : {type_projet}")
    print(f"Lancement du scan SonarQube sur {CLONE_DIR}...")

    commande_base = [
        "docker", "run", "--rm",
        "--network=host",
        "-v", f"{CLONE_DIR}:/usr/src",
        "sonarsource/sonar-scanner-cli",
        f"-Dsonar.projectKey={PROJECT_KEY}",
        "-Dsonar.sources=/usr/src",
        f"-Dsonar.host.url={SONAR_URL}",
        f"-Dsonar.login={SONAR_TOKEN}",
    ]

    if type_projet == "javascript":
        commande_base += ["-Dsonar.language=js"]
    elif type_projet in ("java-plain", "maven", "gradle"):
        commande_base += ["-Dsonar.language=java"]

    result = subprocess.run(commande_base, capture_output=True, text=True)

    if result.returncode != 0:
        print(result.stdout)
        raise RuntimeError(f"Échec du scan SonarQube : {result.stderr}")

    print("Scan SonarQube terminé. Attente de l'indexation (15s)...")
    time.sleep(15)

# ─────────────────────────────────────────
# ÉTAPE 4 — Récupérer les issues
# ─────────────────────────────────────────
def recuperer_alertes_critiques():
    params = {
        "componentKeys": PROJECT_KEY,
        "types":         "BUG,VULNERABILITY",
        "statuses":      "OPEN,REOPENED",
        "severities":    "CRITICAL,BLOCKER",
    }
    try:
        print("Récupération des issues depuis SonarQube...")
        response = requests.get(
            SONAR_API_URL,
            params=params,
            auth=(SONAR_TOKEN, "")
        )
        if response.status_code == 200:
            issues = response.json().get("issues", [])
            print(f"{len(issues)} alerte(s) trouvée(s).")
            return issues
        else:
            print(f"Erreur SonarQube ({response.status_code}) : {response.text}")
            return []
    except Exception as e:
        print(f"Erreur : {e}")
        return []

# ─────────────────────────────────────────
# ÉTAPE 5 — Filtrer les alertes
# ─────────────────────────────────────────
def filtrer_alertes(liste_issues):
    alertes = []
    for issue in liste_issues:
        composant  = issue.get("component", "")
        nom_fichier = composant.split(":")[-1] if ":" in composant else composant
        alertes.append({
            "fichier":  nom_fichier,
            "ligne":    issue.get("line"),
            "message":  issue.get("message"),
            "type":     issue.get("type"),
            "severite": issue.get("severity"),
            "rule":     issue.get("rule"),
        })
    return alertes

# ─────────────────────────────────────────
# ÉTAPE 6 — Lire le code source concerné
# ─────────────────────────────────────────
def lire_code_source(fichier: str, ligne: int, contexte: int = 10) -> str:
    chemin = os.path.join(CLONE_DIR, fichier)
    if not os.path.exists(chemin):
        return "Fichier source introuvable."
    try:
        with open(chemin, "r", encoding="utf-8", errors="ignore") as f:
            lignes = f.readlines()
        debut   = max(0, (ligne or 1) - contexte - 1)
        fin     = min(len(lignes), (ligne or 1) + contexte)
        extrait = "".join(
            f"{i+1}: {l}" for i, l in enumerate(lignes[debut:fin], start=debut)
        )
        return extrait
    except Exception as e:
        return f"Erreur lecture fichier : {e}"

# ─────────────────────────────────────────
# ÉTAPE 7 — Interroger Ollama (Mistral local)
# ─────────────────────────────────────────
def interroger_ia(alerte: dict, code_source: str) -> str:
    prompt = f"""
Tu es un ingénieur expert en cybersécurité et en développement Java/JavaScript.
SonarQube a détecté un problème critique dans notre code.

DÉTAILS DE L'ALERTE :
- Type      : {alerte['type']}
- Sévérité  : {alerte['severite']}
- Règle     : {alerte['rule']}
- Fichier   : {alerte['fichier']}
- Ligne     : {alerte['ligne']}
- Message   : {alerte['message']}

CODE SOURCE CONCERNÉ :
```
{code_source}
```

CONSIGNE :
1. Explique brièvement pourquoi c'est dangereux (2-3 phrases max).
2. Donne le bloc de code corrigé prêt à remplacer.
3. Explique en une phrase ce que tu as changé.
Sois concis et précis.
"""
    payload = {
        "model":   "mistral",
        "prompt":  prompt,
        "stream":  False,
        "options": {"temperature": 0.1}
    }
    try:
        print(f"  → Envoi à l'IA (ligne {alerte['ligne']})...")
        response = requests.post(OLLAMA_URL, json=payload, timeout=120)
        if response.status_code == 200:
            return response.json().get("response", "Aucune réponse.")
        return f"Erreur Ollama ({response.status_code})"
    except Exception as e:
        return f"Impossible de joindre l'IA : {e}"

# ─────────────────────────────────────────
# PIPELINE PRINCIPAL
# ─────────────────────────────────────────
def run_pipeline(github_url: str):
    print("\n" + "="*50)
    print("  PIPELINE DE REMÉDIATION DE CODE — DÉMARRAGE")
    print("="*50 + "\n")

    cloner_repo(github_url)
    type_projet    = detecter_type_projet()
    scanner_projet(type_projet)
    alertes_brutes = recuperer_alertes_critiques()
    alertes        = filtrer_alertes(alertes_brutes)

    if not alertes:
        print("\n✅ Aucune alerte critique trouvée. Code propre !")
        return

    print(f"\n--- Analyse IA de {len(alertes)} alerte(s) ---")
    for i, alerte in enumerate(alertes, 1):
        print(f"\n{'='*40}")
        print(f"[ALERTE #{i}] {alerte['type']} — {alerte['severite']}")
        print(f"Fichier : {alerte['fichier']} | Ligne : {alerte['ligne']}")
        print(f"Message : {alerte['message']}")
        print("-" * 40)

        code       = lire_code_source(alerte["fichier"], alerte["ligne"])
        correction = interroger_ia(alerte, code)

        print("\n📋 Proposition de correction IA :")
        print(correction)
        print("="*40)

    print("\n✅ Pipeline terminé.")

if __name__ == "__main__":
    GITHUB_URL = input("URL du repo GitHub public à analyser : ").strip()
    run_pipeline(GITHUB_URL)