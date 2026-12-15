#Requires -RunAsAdministrator
param(
    [string]$Path  = "C:\Partages\Direction",
    [string]$Group = "Direction",
    [string]$User  = "dgwin"
)
 $ErrorActionPreference = "Stop"

# SIDs connus, independants de la langue de Windows
 $adm = (New-Object Security.Principal.SecurityIdentifier("S-1-5-32-544")).Translate([Security.Principal.NTAccount]).Value
 $grp = "$env:COMPUTERNAME\$Group"

# 1. SMBv1 desactive
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
Write-Host "[=] SMBv1 desactive"

# 2. Groupe local
if (-not (Get-LocalGroup -Name $Group -ErrorAction SilentlyContinue)) {
    New-LocalGroup -Name $Group -Description "TP SMARTTECH" | Out-Null
    Write-Host "[+] groupe $Group cree"
} else { Write-Host "[=] groupe $Group deja present" }

# 3. Utilisateur local (mot de passe saisi, jamais stocke)
if (-not (Get-LocalUser -Name $User -ErrorAction SilentlyContinue)) {
    $secure = Read-Host "Mot de passe pour $User" -AsSecureString
    New-LocalUser -Name $User -Password $secure -PasswordNeverExpires -UserMayNotChangePassword -Description "TP SMARTTECH" | Out-Null
    Write-Host "[+] utilisateur $User cree"
} else { Write-Host "[=] utilisateur $User deja present" }
if (-not (Get-LocalGroupMember -Group $Group -Member $User -ErrorAction SilentlyContinue)) {
    Add-LocalGroupMember -Group $Group -Member $User
    Write-Host "[+] $User ajoute au groupe $Group"
}

# 4. Dossier et droits NTFS
New-Item -ItemType Directory -Force -Path $Path | Out-Null
icacls $Path /inheritance:r /grant "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "${grp}:(OI)(CI)M" | Out-Null
Write-Host "[=] droits NTFS appliques sur $Path"

# 5. Partage SMB et droits de partage
if (Get-SmbShare -Name "Direction" -ErrorAction SilentlyContinue) { Remove-SmbShare -Name "Direction" -Force }
New-SmbShare -Name "Direction" -Path $Path -ChangeAccess $grp -FullAccess $adm -FolderEnumerationMode AccessBased | Out-Null
Write-Host "[=] partage Direction publie"

# 6. Pare-feu : SMB uniquement depuis le reseau hote uniquement
if (-not (Get-NetFirewallRule -DisplayName "TP SMARTTECH SMB" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "TP SMARTTECH SMB" -Direction Inbound -Protocol TCP -LocalPort 445 -RemoteAddress 192.168.56.0/24 -Action Allow -Profile Any | Out-Null
    Write-Host "[+] regle pare-feu creee (445 depuis 192.168.56.0/24)"
} else { Write-Host "[=] regle pare-feu deja presente" }

# 7. Verification
Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol, EnableSMB2Protocol | Format-List
Get-SmbShareAccess -Name "Direction"