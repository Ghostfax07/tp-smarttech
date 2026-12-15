# remise-en-etat.ps1 - TP SMARTTECH : remet PC-WIN dans son etat initial (fin de TP)
# Usage (PowerShell administrateur) :
#   powershell -ExecutionPolicy Bypass -File C:\TP\remise-en-etat.ps1
#   powershell -ExecutionPolicy Bypass -File C:\TP\remise-en-etat.ps1 -GarderSsh  (garde la cle SSH)
# Attention : supprime C:\Partages\Direction et son contenu.

param([switch]$GarderSsh)

Write-Host "=== Remise en etat de PC-WIN (TP SMARTTECH) ==="

# 1) Regle NRPT (Remove-DnsClientNrptRule refuse -Namespace sur Windows 11 :
#    on tente le pipeline, avec un secours WMI, et on verifie le resultat)
 $nrpt = Get-DnsClientNrptRule | Where-Object { $_.Namespace -like "*glsi.lan*" }
if ($nrpt) {
    try {
        $nrpt | Remove-DnsClientNrptRule -Force -ErrorAction Stop
    } catch {
        Write-Warning "Pipeline refuse ($($_.Exception.Message)), suppression par WMI"
        Get-CimInstance -Namespace "root/StandardCimv2" -ClassName "MSFT_DNSClientNRPTRule" |
            Where-Object { $_.Namespace -like "*glsi.lan*" } | Remove-CimInstance
    }
} else {
    Write-Host "Regle NRPT deja absente"
}
if (Get-DnsClientNrptRule | Where-Object { $_.Namespace -like "*glsi.lan*" }) {
    Write-Warning "ERREUR : la regle NRPT est encore presente"
} else {
    Write-Host "Regle NRPT absente : OK"
}

# 2) Partage Direction
if (Get-SmbShare -Name "Direction" -ErrorAction SilentlyContinue) {
    Remove-SmbShare -Name "Direction" -Force
    Write-Host "Partage Direction supprime"
} else { Write-Host "Partage Direction deja absent" }

# 3) Dossier partage
if (Test-Path "C:\Partages\Direction") {
    Remove-Item "C:\Partages\Direction" -Recurse -Force
    Write-Host "Dossier C:\Partages\Direction supprime"
} else { Write-Host "Dossier C:\Partages\Direction deja absent" }

# 4) Compte et groupe dedies
if (Get-LocalUser -Name "dgwin" -ErrorAction SilentlyContinue) {
    Remove-LocalUser -Name "dgwin"; Write-Host "Utilisateur dgwin supprime"
} else { Write-Host "Utilisateur dgwin deja absent" }

if (Get-LocalGroup -Name "Direction" -ErrorAction SilentlyContinue) {
    Remove-LocalGroup -Name "Direction"; Write-Host "Groupe Direction supprime"
} else { Write-Host "Groupe Direction deja absent" }

# 5) Regles de pare-feu du TP (verifie le nom exact avec :
#    Get-NetFirewallRule | Where-Object DisplayName -like '*Direction*')
 $fw = Get-NetFirewallRule -DisplayName "*SMARTTECH*" -ErrorAction SilentlyContinue
if ($fw) {
    foreach ($r in $fw) { Write-Host "Regle pare-feu supprimee : $($r.DisplayName)"; Remove-NetFirewallRule -Name $r.Name }
} else { Write-Host "Aucune regle de pare-feu SMARTTECH trouvee (voir commande de verification ci-dessus)" }

# 6) Cle SSH du TP et empreinte srv dans known_hosts
if ($GarderSsh) {
    Write-Host "Cle SSH conservee (-GarderSsh)"
} elseif (Test-Path "$env:USERPROFILE\.ssh") {
    Remove-Item "$env:USERPROFILE\.ssh" -Recurse -Force
    Write-Host "Cle SSH et known_hosts supprimes"
}

# 7) SMBv1 : on le laisse desactive, c'est l'etat par defaut de Windows 11
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol

Clear-DnsClientCache
Write-Host "=== Remise en etat terminee ==="