# TP SMARTTECH - Services réseau intégrés (glsi.lan)

Intégration de Kea (DHCP), BIND9 (DNS), SSH, RDP, noVNC et d'un partage de fichiers SMB/Samba pour la PME SMARTTECH.
Tout est configuré par fichiers versionnés et vérifié par des tests automatisés.

## Architecture

| Machine   | Rôle                                   | Adresse                          |
|-----------|----------------------------------------|----------------------------------|
| PC-WIN    | Poste Windows 11, partage Direction    | 192.168.56.1 (hôte uniquement)   |
| srv       | Kea, DNS, SSH, RDP, noVNC, Samba       | 192.168.56.10 (enp0s8) + pont (enp0s3, Internet) |
| cli-linux | Client, tests, montage CIFS            | 192.168.56.50 (réservation Kea)  |

Réseau : 192.168.56.0/24, domaine glsi.lan, DNS 192.168.56.10.
Règle absolue : Kea (et Samba, DNS, noVNC) n'écoutent jamais sur la carte en pont.

## Arborescence

```
conf/kea/      kea-dhcp4.conf
conf/dns/      named.conf.*, zones directe et inverse
conf/samba/    smb.conf
conf/ssh/      sshd_config
conf/systemd/  vncserver@.service, novnc.service
conf/cifs/     fstab-cli-linux
spec/          matrice-droits.yaml
scripts/linux/ provision.py
scripts/windows/ configure-direction.ps1, remise-en-etat.ps1
tests/         tests_tp.py
docs/          rapport.md, captures/
```

## Utilisation

Provisionnement (srv) : lit la matrice, crée groupes, utilisateurs, comptes Samba, dossiers et ACL. Relançable sans doublon.

```bash
cd ~/tp-smarttech
sudo python3 scripts/linux/provision.py
```

Tests (une seule commande depuis cli-linux) :

```bash
ssh -t debcheikh@srv.glsi.lan 'cd ~/tp-smarttech && sudo python3 tests/tests_tp.py'
```

Windows (PowerShell administrateur sur PC-WIN) :

```powershell
powershell -ExecutionPolicy Bypass -File C:\TP\configure-direction.ps1
powershell -ExecutionPolicy Bypass -File C:\TP\remise-en-etat.ps1   # fin de TP
```

## Ajouter un utilisateur (démo)

1. Ajouter un bloc sous `utilisateurs:` dans `spec/matrice-droits.yaml`.
2. `sudo python3 scripts/linux/provision.py`
3. Relancer les tests : le nouvel utilisateur est testé automatiquement.

## Sécurité

- SMB3 minimum, signature obligatoire, chiffrement exigé sur `direction`, aucun accès invité.
- Samba limité à lo et enp0s8. SSH par clé uniquement.
- Aucun mot de passe dans le dépôt : ils sont générés dans `/root/.smarttech-passwords` (root, hors dépôt). Les identifiants CIFS sont dans `/etc/cifs-cred-direction` (600). Les `.pcap` sont ignorés par Git.
