[English version](../ssh-crypto-policy.md)

# Politique cryptographique SSH

La politique dit quels algorithmes Heimdall-rs propose à un serveur SSH.

| Niveau | Ce qui est proposé |
|---|---|
| **Standard (post-quantique + moderne prioritaire)** | Les algorithmes par défaut, l'échange de clés hybride post-quantique en premier. Une session qu'une version antérieure avait réglée pour autoriser les anciens algorithmes les reçoit encore, après les autres, et son éditeur affiche Compatible ancien. |
| **Moderne strict (SecNumCloud / ANSSI)** | Seulement les échanges de clés les plus forts : ML-KEM768 avec X25519, Curve25519, Diffie-Hellman groupes 16 et 18 avec SHA-512. Les chiffrements, MAC et clés d'hôte sont ceux de Standard. Heimdall-rs ne signe jamais en SHA-1. Les anciens algorithmes qu'une version antérieure autorisait pour une session sont ignorés. |
| **Compatible ancien (anciens équipements)** | Standard, puis Diffie-Hellman en SHA-1, les chiffrements CBC et 3DES, HMAC-SHA1 et les clés d'hôte RSA en SHA-1. |

## Où la choisir

- **Paramètres > SSH > Session**, carte "Reconnexion auto SSH", "Politique cryptographique
  SSH" : le niveau global.
- L'éditeur d'une session, onglet **Options**, et la boîte d'une passerelle SSH,
  "Politique crypto" : **Utiliser le réglage global**, ou un niveau propre.

Un niveau propre l'emporte sur le niveau global, même quand il est plus faible : l'éditeur le
dit alors. Chaque saut d'une route, passerelle ou cible, utilise son propre niveau. Un
changement s'applique aux connexions ouvertes ensuite. Parmi les lancements en attente de
démarrage, seuls ceux de PuTTY et du Bureau à distance sont abandonnés, et l'enregistrement
du niveau d'une passerelle n'en abandonne aucun.

## Ce que le niveau strict refuse

- Un serveur ou une passerelle qui n'a aucun des algorithmes de la politique. Le message
  nomme le saut et ce que le serveur propose. Un tunnel refusé ainsi n'est pas retenté.
- Une session réglée pour s'ouvrir dans PuTTY : la politique ne peut pas être imposée à
  PuTTY. Ouvrez-la dans un onglet.

## Le fichier

Les niveaux sont gardés dans `ssh-policy.toml`, à côté des profils. Le fichier n'existe
que si quelque chose diffère du réglage par défaut : une nouvelle installation n'en a pas et se
connecte en Standard.

Quand ce fichier est inutilisable (absent alors qu'un niveau a été réglé, illisible, endommagé, trop volumineux, ou écrit par une version plus
récente), **aucune connexion SSH n'est établie** tant qu'il n'est pas réparé ou
réinitialisé. Heimdall-rs le dit au démarrage et dans les paramètres, et propose
**Réinitialiser la politique SSH**. La réinitialisation perd le niveau global, celui de
chaque session et passerelle, la confirmation de l'agent et les variables ; les sessions,
passerelles et mots de passe sont conservés, ainsi qu'une copie du fichier à côté (aucune quand le fichier est absent). Après une
réinitialisation, ou quand le niveau global n'est plus strict, les sessions qu'une version
antérieure avait réglées pour autoriser les anciens algorithmes les reçoivent de nouveau.

Le bouton **Valeurs par défaut** des paramètres conserve la politique.

## En venant du Heimdall C#

L'import ne reprend que le niveau **strict** :

- pour les sessions, depuis tout fichier C# ;
- pour les passerelles, depuis les données C# de ce poste (ou une copie de celles-ci), pas
  depuis un fichier que vous choisissez. Une passerelle déjà enregistrée garde son niveau.

Tout le reste est listé dans le bilan de l'import comme non repris : les niveaux Compatible
ancien, le niveau strict d'une passerelle d'un fichier choisi, et tout niveau strict qui n'a
pas pu être écrit. Le niveau **global** du C# n'est pas importé, et l'import ne le dit pas : réglez-le dans les
paramètres.

## Limites

- Sous Strict, un serveur à clé RSA peut encore signer l'échange de clés en SHA-1 : la
  bibliothèque SSH ne vérifie pas l'algorithme de cette signature.
- L'**export** n'écrit pas les niveaux, ni un niveau propre ni le niveau hérité.
- Une version plus ancienne de Heimdall-rs ne lit pas le fichier de politique.
