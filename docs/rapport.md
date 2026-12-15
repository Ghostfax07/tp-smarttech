# Rapport - TP SMARTTECH (glsi.lan)

Binomes : Cheikh Ahmed Tidiane Cherif Ndoye -- Emmanuel Dibor Dione  - Date : 15 décembre 2026

## 1. Architecture et plan d'adressage

Le réseau de TP est un réseau privé 192.168.56.0/24 (carte « hôte uniquement »), sur lequel le domaine glsi.lan est déployé. Il comprend PC-WIN (192.168.56.1), le serveur srv (192.168.56.10) qui héberge DHCP, DNS, SSH, RDP/noVNC et Samba, et le client cli-linux (192.168.56.50, adresse réservée par Kea). srv dispose d'une seconde carte en pont réservée à Internet ; aucun service du TP n'y écoute.

| Machine   | Rôle                | Carte             | Adresse |
|-----------|---------------------|-------------------|---------|
| PC-WIN    | Poste Windows 11    | Hôte uniquement   | 192.168.56.1 |
| srv       | Serveur             | Hôte uniquement   | 192.168.56.10 |
| srv       | Internet            | Pont              | DHCP de la box |
| cli-linux | Client              | Hôte uniquement   | 192.168.56.50 (réservation) |

Plage dynamique Kea : 192.168.56.100 à 192.168.56.200.

Schéma :

```
            Internet
               |
        [box / pont enp0s3]
               |
 PC-WIN ----- srv (enp0s8) ----- cli-linux
 .56.1        .56.10             .56.50
        réseau hôte uniquement 192.168.56.0/24
```

Noms DNS : srv, pc-win, cli-linux (enregistrements A et PTR) ; fichiers et bureau (CNAME vers srv).

## 2. Configuration réseau de srv

srv dispose de deux cartes : enp0s3 en mode pont (accès Internet) et enp0s8 en réseau privé hôte, statique sur 192.168.56.10/24 dans /etc/network/interfaces. Le DHCP de VirtualBox est désactivé sur ce réseau pour que Kea soit le seul serveur DHCP. Connectivité avec PC-WIN validée par ping. Capture : ip -br a et ping.

## 3. Kea (DHCPv4)

Kea écoute exclusivement sur enp0s8, jamais sur le pont. Il sert 192.168.56.0/24 avec la plage 192.168.56.100-200, distribue le DNS 192.168.56.10 et le domaine glsi.lan, et réserve 192.168.56.50 à cli-linux par son adresse MAC. Syntaxe validée par kea-dhcp4 -t. Vérifié sur cli-linux : adresse 192.168.56.50/24, nameserver 192.168.56.10, search glsi.lan. Fichier : conf/kea/kea-dhcp4.conf.

## 4. DNS (BIND9)

BIND9 écoute sur 127.0.0.1 et 192.168.56.10 (IPv6 désactivé) et ne répond qu'au réseau 192.168.56.0/24. Il est maître de glsi.lan (A pour srv, pc-win, cli-linux ; CNAME fichiers et bureau) et de la zone inverse 56.168.192.in-addr.arpa. Récursion pour le réseau local avec 8.8.8.8 et 1.1.1.1 comme redirecteurs. Zones validées par named-checkzone puis testées avec dig. Fichiers : conf/dns/.

## 5. SSH par clé uniquement

Des clés ed25519 ont été générées sur cli-linux et PC-WIN et installées dans authorized_keys sur srv. Une fois les connexions par clé validées, l'authentification par mot de passe a été désactivée (PasswordAuthentication no, KbdInteractiveAuthentication no, PermitRootLogin no). Une tentative sans clé est refusée (Permission denied (publickey)). Fichier : conf/ssh/sshd_config.

## 6. Accès graphique : RDP et noVNC

xrdp écoute sur le port 3389 et ouvre un bureau XFCE (session X11 explicite dans ~/.xsession, GNOME étant instable sous xrdp). TigerVNC, lancé par le service systemd vncserver@2, n'écoute que sur le bouclage (127.0.0.1:5902). noVNC/websockify (service novnc) l'expose sur 192.168.56.10:6080 uniquement. Les deux démarrent avec srv. Fichiers : conf/systemd/. Le mot de passe VNC reste dans ~/.vnc, hors dépôt.

## 7. Résolution des noms côté Windows

PC-WIN interroge le DNS de srv uniquement pour glsi.lan, grâce à une règle ciblée (Add-DnsClientNrptRule -Namespace ".glsi.lan" -NameServers "192.168.56.10"). Le DNS du reste du système n'est pas modifié. Vérifié par Resolve-DnsName, puis par mstsc /v:bureau.glsi.lan et http://bureau.glsi.lan:6080/vnc.html.

## 8. Matrice des droits et provisionnement

Le fichier spec/matrice-droits.yaml décrit groupes, utilisateurs et droits. Le script scripts/linux/provision.py le lit et crée ou met à jour groupes, utilisateurs, comptes Samba, dossiers et ACL. Il est idempotent : une seconde exécution n'affiche que des constats ([=]). Les mots de passe sont générés aléatoirement et stockés hors dépôt (/root/.smarttech-passwords, root seul).

| Utilisateur | Groupes         | projets | direction | homes        |
|-------------|-----------------|---------|-----------|--------------|
| bouki       | glsi            | rw      | refusé    | son dossier  |
| toto        | glsi            | rw      | refusé    | son dossier  |
| dg          | glsi, direction | rw      | rw        | son dossier  |

## 9. Samba sur srv

smbd écoute uniquement sur lo et enp0s8 (bind interfaces only) ; NetBIOS est désactivé. SMB3 minimum, signature obligatoire, chiffrement exigé sur direction, aucun accès invité (map to guest = Never, guest ok = No, restrict anonymous = 2). Les droits fins reposent sur les ACL posées par provision.py. Fichier : conf/samba/smb.conf.

## 10. Preuve du chiffrement (tcpdump)

Un fichier contenant la chaîne CONFIDENTIEL-DIRECTION-2026 a été écrit puis relu depuis cli-linux dans direction, pendant une capture sur enp0s8 (port 445). Avec smb encrypt = off (temporaire), la chaîne apparaît en clair (2 occurrences, 0 message SMB3 chiffré). Avec smb encrypt = required (configuration définitive), 0 occurrence et 16 messages SMB3 chiffrés. Les .pcap ne sont pas versionnés (échanges d'authentification).

## 11. Partage Windows « Direction » et remise en état

Le script configure-direction.ps1 désactive SMBv1, crée le groupe Direction et le compte dgwin (mot de passe saisi à l'exécution, jamais stocké), crée C:\Partages\Direction avec des droits NTFS limités aux administrateurs, SYSTEM et au groupe Direction, publie le partage avec les droits correspondants et n'ouvre le port 445 qu'à 192.168.56.0/24. Il est idempotent. Le script remise-en-etat.ps1 annule ces modifications (partage, dossier, comptes, pare-feu, règle NRPT, clé SSH). Sa validation a révélé que Remove-DnsClientNrptRule refuse -Namespace sous Windows 11 : la version corrigée supprime par pipeline, avec secours WMI, et vérifie le résultat avant d'annoncer le succès.

## 12. Montage permanent depuis cli-linux

Le partage Direction de PC-WIN est monté par le nom pc-win.glsi.lan en SMB 3.1.1 sur /mnt/direction. Les identifiants sont dans /etc/cifs-cred-direction (root:root, 600), absents de fstab et du dépôt ; un montage par un utilisateur non privilégié échoue (erreur 13). La ligne fstab (credentials, _netdev, nofail) est validée par findmnt --verify, et nofail évite de bloquer le démarrage si PC-WIN est éteint. Fichier : conf/cifs/fstab-cli-linux.

## 13. Rapport de tests

Commande unique depuis cli-linux : ssh -t debcheikh@srv.glsi.lan 'cd ~/tp-smarttech && sudo python3 tests/tests_tp.py'

Le script affiche pour chaque test l'attendu et l'obtenu ; un test n'est OK que si les deux correspondent.

| Domaine     | Vérifications | Résultat |
|-------------|---------------|----------|
| DHCP        | réservation servie, client joignable | OK |
| DNS         | 5 noms, PTR, résolution externe | OK |
| SSH         | mot de passe refusé, root refusé, clé acceptée, tentative sans clé refusée | OK |
| Ports       | Samba, noVNC, DNS jamais sur 0.0.0.0 ni le pont ; VNC sur bouclage ; SSH, RDP ouverts | OK |
| Matrice     | chaque ligne générée depuis le YAML (projets, direction, homes) | OK |
| Invité      | consultation anonyme et projets sans identifiants refusés | OK |
| Chiffrement | smb encrypt = required, connexion chiffrée, AES-128-GCM constaté dans smbstatus | OK |

Bilan : 36 tests réussis, 0 en échec.

Limites connues : xrdp (3389) écoute sur toutes les interfaces, y compris le pont ; le sujet ne l'interdit pas, mais il pourrait être restreint à enp0s8.

## 14. Gestion de version

Configurations et scripts sont versionnés dans un dépôt Git privé (GitHub), sans mot de passe ; .gitignore exclut clés, secrets et .pcap.
