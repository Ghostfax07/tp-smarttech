#!/usr/bin/env python3
"""
tests_tp.py - Tests SMARTTECH (glsi.lan), generes depuis spec/matrice-droits.yaml.
Usage sur srv :  cd ~/tp-smarttech && sudo python3 tests/tests_tp.py
Un test n'est OK que si le resultat OBSERVE correspond au resultat ATTENDU.
Aucun mot de passe n'est affiche ; les fichiers d'authentification
temporaires sont en 600 et supprimes apres usage.
"""

import os
import re
import subprocess
import sys
import time

import yaml

SRV = "192.168.56.10"
SSH_USER = "debcheikh"
PASS_FILE = "/root/.smarttech-passwords"
BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
YAML_FILE = os.path.join(BASE, "spec", "matrice-droits.yaml")

compteur = {"ok": 0, "echec": 0}


# --------------------------------------------------------------------------
# Utilitaires
# --------------------------------------------------------------------------

def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str),
                           capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"


def test(section, nom, attendu, obtenu, ok):
    etat = "OK" if ok else "ECHEC"
    compteur["ok" if ok else "echec"] += 1
    obtenu = str(obtenu or "").strip().replace("\n", " | ") or "(vide)"
    print(f"[{etat}] {section} :: {nom}")
    print(f"        attendu : {attendu}")
    print(f"        obtenu  : {obtenu[:180]}")


def titre(txt):
    print(f"\n=== {txt} ===")


# --------------------------------------------------------------------------
# Entrees : matrice YAML et mots de passe (hors depot)
# --------------------------------------------------------------------------

try:
    with open(YAML_FILE) as f:
        matrice = yaml.safe_load(f)
except FileNotFoundError:
    sys.exit(f"ERREUR : {YAML_FILE} introuvable - lancer depuis ~/tp-smarttech.")

mots_de_passe = {}
if os.path.exists(PASS_FILE):
    with open(PASS_FILE) as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne or ligne.startswith("#"):
                continue
            for sep in ("=", ":"):
                if sep in ligne:
                    k, _, v = ligne.partition(sep)
                    mots_de_passe.setdefault(k.strip(), v.strip())
                    break

utilisateurs = matrice["utilisateurs"]
manquants = [u for u in utilisateurs if not mots_de_passe.get(u)]
if manquants:
    sys.exit(f"ERREUR : mot de passe absent pour {', '.join(manquants)}.\n"
             f"Lancer d'abord scripts/linux/provision.py, ou ajouter dans "
             f"{PASS_FILE} une ligne 'utilisateur=motdepasse' par compte.")


def membres(groupe):
    return [u for u, cfg in utilisateurs.items()
            if groupe in cfg.get("groupes", [])]


def ecrire_auth(user):
    chemin = f"/tmp/.smbauth-{user}"
    with open(chemin, "w") as f:
        f.write(f"username = {user}\npassword = {mots_de_passe[user]}\n")
    os.chmod(chemin, 0o600)
    return chemin


def smb(user, service, commande, protection=None):
    """smbclient avec fichier d'authentification temporaire (600, supprime apres).
    protection : 'encrypt' ou 'off' -> --client-protection (Samba 4.17+)."""
    auth = ecrire_auth(user)
    opts = ["smbclient", f"//{SRV}/{service}", "-A", auth, "-c", commande]
    if protection:
        opts.insert(1, f"--client-protection={protection}")
    try:
        return run(opts)
    finally:
        os.remove(auth)


def essai_ecriture(user, service):
    """Depose puis efface un fichier : prouve la lecture-ecriture."""
    local = f"/tmp/tp-ecriture-{user}-{service}.txt"
    with open(local, "w") as f:
        f.write(f"test d'ecriture de {user} sur {service}\n")
    rc, out = smb(user, service,
                  f"put {local} tp-test-{user}.txt; ls; rm tp-test-{user}.txt")
    os.remove(local)
    return rc, out


# --------------------------------------------------------------------------
# 1. DHCP
# --------------------------------------------------------------------------

titre("DHCP")
rc, out = run("test -f /var/lib/kea/kea-leases4.csv && "
              "grep -c '192.168.56.50' /var/lib/kea/kea-leases4.csv")
if rc == 0:
    test("DHCP", "reservation servie par Kea", "192.168.56.50 present dans les baux",
         f"{out.strip()} entree(s) dans kea-leases4.csv", int(out.strip() or 0) > 0)
else:
    rc2, out2 = run("journalctl -u kea-dhcp4-server --no-pager | grep -c '192.168.56.50'")
    ok = rc2 == 0 and out2.strip().isdigit() and int(out2) > 0
    test("DHCP", "reservation servie par Kea", "192.168.56.50 servi (baux ou journaux)",
         "fichier de baux absent ; journaux Kea : " + (out2.strip() or "0"), ok)
rc, out = run("ping -c1 -W2 192.168.56.50")
test("DHCP", "client cli-linux joignable", "ping reussi (code retour 0)", out, rc == 0)

# --------------------------------------------------------------------------
# 2. DNS
# --------------------------------------------------------------------------

titre("DNS (interroge comme un client du reseau)")
dns_cibles = {
    "srv.glsi.lan": "192.168.56.10",
    "pc-win.glsi.lan": "192.168.56.1",
    "cli-linux.glsi.lan": "192.168.56.50",
    "fichiers.glsi.lan": "192.168.56.10",
    "bureau.glsi.lan": "192.168.56.10",
}
for nom, ip in dns_cibles.items():
    rc, out = run(f"dig @{SRV} {nom} +short")
    test("DNS", nom, f"resout vers {ip}", out, ip in out)
rc, out = run(f"dig @{SRV} -x 192.168.56.50 +short")
test("DNS", "zone inverse (PTR)", "cli-linux.glsi.lan", out, "cli-linux.glsi.lan" in out)
rc, out = run(f"dig @{SRV} debian.org +short")
test("DNS", "resolution externe (redirecteurs)", "au moins une adresse renvoyee",
     out, bool(out.strip()))

# --------------------------------------------------------------------------
# 3. SSH
# --------------------------------------------------------------------------

titre("SSH (configuration effective de sshd)")
rc, sshd_out = run("sshd -T")


def sshd_valeur(cle):
    for l in sshd_out.splitlines():
        if l.strip().startswith(cle):
            return l.strip()
    return "(absent)"


for cle, attendu in [("passwordauthentication", "passwordauthentication no"),
                     ("permitrootlogin", "permitrootlogin no"),
                     ("pubkeyauthentication", "pubkeyauthentication yes")]:
    test("SSH", cle, attendu, sshd_valeur(cle), sshd_valeur(cle) == attendu)

rc, out = run(["ssh", "-o", "BatchMode=yes", "-o", "PubkeyAuthentication=no",
               "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
               f"{SSH_USER}@{SRV}", "true"])
test("SSH", "tentative sans cle", "refus 'Permission denied'",
     out, rc != 0 and "Permission denied" in out)

# --------------------------------------------------------------------------
# 4. Exposition des ports
# --------------------------------------------------------------------------

titre("Exposition des services (ss -lnt)")
rc, out = run("ss -lnt")
ecoutes = {}
for ligne in out.splitlines():
    parts = ligne.split()
    if len(parts) >= 4 and parts[0] == "LISTEN":
        m = re.match(r"(.*):(\d+)$", parts[3])
        if m:
            ecoutes.setdefault(m.group(2), set()).add(m.group(1))

bridge = None
rc, out = run("ip -4 -o addr show enp0s3")
m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)", out)
if rc == 0 and m:
    bridge = m.group(1)

interdits = {"0.0.0.0", "::", "[::]", "*", bridge} - {None}
for port, nom in [("445", "Samba"), ("6080", "noVNC"), ("53", "DNS BIND")]:
    b = ecoutes.get(port, set())
    ok = SRV in b and not (b & interdits)
    test("Ports", f"{nom} :{port}",
         f"ecoute sur {SRV}, jamais sur 0.0.0.0 ni sur la carte en pont ({bridge or 'absente'})",
         ", ".join(sorted(b)) or "port non ouvert", ok)

b = ecoutes.get("5902", set())
test("Ports", "VNC :5902", "ecoute uniquement sur le bouclage (127.0.0.1 / ::1)",
     ", ".join(sorted(b)) or "port non ouvert",
     bool(b) and {a.strip("[]") for a in b} <= {"127.0.0.1", "::1"})
b = ecoutes.get("22", set())
test("Ports", "SSH :22", "port ouvert", ", ".join(sorted(b)) or "port non ouvert", bool(b))
b = ecoutes.get("3389", set())
test("Ports", "RDP :3389", "port ouvert", ", ".join(sorted(b)) or "port non ouvert", bool(b))

# --------------------------------------------------------------------------
# 5. Matrice des droits (generee depuis le YAML)
# --------------------------------------------------------------------------

titre("Matrice des droits (depuis spec/matrice-droits.yaml)")
liste_users = list(utilisateurs)

for nom_partage, cfg in matrice["partages"].items():
    acces = cfg.get("acces", {})
    if nom_partage == "homes":
        for user in liste_users:
            rc, out = essai_ecriture(user, user)
            test("Matrice", f"{user} -> homes ({user})", "acces en ecriture",
                 "fichier depose puis supprime" if rc == 0 else out, rc == 0)
        # Chacun ne doit PAS entrer chez le suivant
        if len(liste_users) > 1:
            for i, user in enumerate(liste_users):
                autre = liste_users[(i + 1) % len(liste_users)]
                rc, out = smb(user, autre, "ls")
                test("Matrice", f"{user} -> homes de {autre}",
                     "refus NT_STATUS_ACCESS_DENIED", out,
                     rc != 0 and "NT_STATUS_ACCESS_DENIED" in out)
        continue

    autorises = set()
    for groupe in acces:
        autorises.update(membres(groupe))
    for user in liste_users:
        if user in autorises:
            rc, out = essai_ecriture(user, nom_partage)
            test("Matrice", f"{user} -> {nom_partage}", "acces en ecriture (rw)",
                 "fichier depose puis supprime" if rc == 0 else out, rc == 0)
        else:
            rc, out = smb(user, nom_partage, "ls")
            if rc == 0:
                test("Matrice", f"{user} -> {nom_partage}", "REFUS",
                     "acces accorde : VIOLATION DE LA MATRICE", False)
            elif "NT_STATUS_ACCESS_DENIED" in out:
                test("Matrice", f"{user} -> {nom_partage}",
                     "refus NT_STATUS_ACCESS_DENIED", out, True)
            elif "NT_STATUS_LOGON_FAILURE" in out:
                test("Matrice", f"{user} -> {nom_partage}", "refus d'acces",
                     "LOGON_FAILURE : verifier le mot de passe dans " + PASS_FILE, False)
            else:
                test("Matrice", f"{user} -> {nom_partage}", "refus d'acces", out, False)

# --------------------------------------------------------------------------
# 6. Invite
# --------------------------------------------------------------------------

titre("Acces invite")
rc, out = run(["smbclient", "-L", f"//{SRV}", "-N"])
refuse = rc != 0 and ("NT_STATUS_LOGON_FAILURE" in out or "NT_STATUS_ACCESS_DENIED" in out)
test("Invite", "consultation anonyme", "refus (LOGON_FAILURE ou ACCESS_DENIED)", out, refuse)
rc, out = run(["smbclient", f"//{SRV}/projets", "-N", "-c", "ls"])
refuse = rc != 0 and ("NT_STATUS_LOGON_FAILURE" in out or "NT_STATUS_ACCESS_DENIED" in out)
test("Invite", "projets sans identifiants", "refus (LOGON_FAILURE ou ACCESS_DENIED)", out, refuse)

# --------------------------------------------------------------------------
# 7. Chiffrement du partage direction
# --------------------------------------------------------------------------

titre("Chiffrement du partage direction")

# 7a. Configuration lue par testparm
rc, out = run("testparm -s 2>/dev/null")
bloc, courant = "", None
for ligne in out.splitlines():
    l = ligne.strip()
    if l.startswith("[") and l.endswith("]"):
        courant = l.strip("[]")
    elif courant == "direction":
        bloc += l + "\n"
ligne_encrypt = [l for l in bloc.splitlines() if "encrypt" in l]
test("Chiffrement", "configuration smb encrypt", "smb encrypt = required",
     ligne_encrypt or bloc.strip()[:120] or "(section direction non trouvee)",
     "smb encrypt = required" in bloc)

# 7b. Connexion avec client exigeant le chiffrement
rc, out = smb("dg", "direction", "ls", protection="encrypt")
test("Chiffrement", "connexion chiffree (client exigeant)", "ls reussi",
     "ls reussi" if rc == 0 else out, rc == 0)


# 7c. Le serveur impose le chiffrement meme a un client qui ne le demande pas.
#     smbstatus affiche le chiffrement sur la ligne du PARTAGE (pas de la session).
def session_chiffree_sans_demande():
    auth = ecrire_auth("dg")
    ligne_trouvee, diag = None, ""
    proc = None
    try:
        proc = subprocess.Popen(
            ["smbclient", f"//{SRV}/direction", "-A", auth, "--client-protection=off"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True)
        deadline = time.time() + 10
        while time.time() < deadline and ligne_trouvee is None:
            time.sleep(1)
            etat = subprocess.run(["smbstatus"], capture_output=True, text=True).stdout
            for l in etat.splitlines():
                p = l.split()
                if p and p[0] == "direction" and ("GCM" in l or "CCM" in l):
                    ligne_trouvee = l.strip()
                    break
    finally:
        if proc is not None:
            try:
                proc.stdin.write("quit\n")
                proc.stdin.flush()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
                proc.wait()
            try:
                diag = (proc.stdout.read() or "").strip()
            except Exception:
                diag = ""
        try:
            os.remove(auth)
        except OSError:
            pass
    return ligne_trouvee, diag


ligne_smb, diag = session_chiffree_sans_demande()
test("Chiffrement", "chiffrement impose (client qui ne le demande pas)",
     "partage direction vu chiffre (AES-xxx-GCM/CCM) dans smbstatus",
     ligne_smb or f"aucune ligne chiffree pour direction - sortie smbclient : {diag or '(vide)'}",
     ligne_smb is not None)

# --------------------------------------------------------------------------
# Bilan
# --------------------------------------------------------------------------

print("\n=== BILAN ===")
print(f"Tests reussis : {compteur['ok']}  -  Tests en echec : {compteur['echec']}")
if compteur["echec"]:
    print("DES TESTS ANNONCES ONT ECHOUE : a corriger avant la demo.")
    sys.exit(1)
print("Tous les tests annonces ont reellement reussi.")
