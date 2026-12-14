#!/usr/bin/env python3
"""Lit spec/matrice-droits.yaml puis crée ou met à jour groupes, utilisateurs,
comptes Samba et dossiers. Relançable sans erreur ni doublon."""
import grp, os, pwd, secrets, subprocess, sys
import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "..", "spec", "matrice-droits.yaml")
# Les mots de passe restent HORS du dépôt, lisibles par root seulement
PASSFILE = os.environ.get("SMARTTECH_PASSFILE", "/root/.smarttech-passwords")
PERM = {"rw": "rwx", "r": "r-x"}


def run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)


def group_exists(name):
    try:
        grp.getgrnam(name)
        return True
    except KeyError:
        return False


def user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def samba_user_exists(name):
    out = subprocess.run(["pdbedit", "-L"], capture_output=True, text=True).stdout
    return any(line.split(":")[0] == name for line in out.splitlines())


def load_passwords():
    pw = {}
    if os.path.exists(PASSFILE):
        for line in open(PASSFILE):
            if "=" in line:
                u, p = line.rstrip("\n").split("=", 1)
                pw[u] = p
    return pw


def save_password(user, password):
    fd = os.open(PASSFILE, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(f"{user}={password}\n")


def main():
    if os.geteuid() != 0:
        sys.exit("Ce script doit être lancé avec sudo.")
    spec = yaml.safe_load(open(SPEC))
    passwords = load_passwords()

    # 1. Groupes
    for g in spec["groupes"]:
        if group_exists(g):
            print(f"[=] groupe {g} déjà présent")
        else:
            run(["groupadd", g])
            print(f"[+] groupe {g} créé")

    # 2. Utilisateurs Linux et comptes Samba
    for u, info in spec["utilisateurs"].items():
        groupes = ",".join(info["groupes"])
        if user_exists(u):
            run(["usermod", "-aG", groupes, u])
            print(f"[=] utilisateur {u} déjà présent (groupes : {groupes})")
        else:
            run(["useradd", "-m", "-s", "/usr/sbin/nologin", "-G", groupes, u])
            print(f"[+] utilisateur {u} créé (groupes : {groupes})")

        if samba_user_exists(u):
            print(f"[=] compte Samba {u} déjà présent")
        else:
            if u not in passwords:
                passwords[u] = secrets.token_urlsafe(12)
                save_password(u, passwords[u])
                print(f"[!] mot de passe de {u} généré dans {PASSFILE}")
            p = passwords[u]
            run(["smbpasswd", "-a", "-s", u], input=f"{p}\n{p}\n", text=True)
            print(f"[+] compte Samba {u} créé")

    # 3. Dossiers des partages et droits (ACL)
    os.makedirs("/srv/samba", exist_ok=True)
    os.chmod("/srv/samba", 0o755)
    for nom, part in spec["partages"].items():
        if nom == "homes":
            continue
        chemin = part["chemin"]
        os.makedirs(chemin, exist_ok=True)
        run(["chown", "root:root", chemin])
        run(["chmod", "2770", chemin])
        for g, acces in part["acces"].items():
            run(["setfacl", "-m", f"g:{g}:{PERM[acces]}", chemin])
            run(["setfacl", "-d", "-m", f"g:{g}:{PERM[acces]}", chemin])
        print(f"[=] dossier {chemin} prêt (droits : {part['acces']})")


if __name__ == "__main__":
    main()
