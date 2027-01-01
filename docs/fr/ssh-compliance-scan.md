[English version](../ssh-compliance-scan.md)

# Analyse de conformité SSH hors ligne

L'Auditeur de clé SSH peut passer en revue toute votre configuration SSH d'un coup. Sa carte
"Conformité du parc SSH" a un bouton **Analyser le parc**. L'analyse ne fait que lire des
fichiers : elle ne se connecte à rien et n'ouvre aucun mot de passe enregistré.

## Ce qu'elle lit

- les fichiers de clé et de certificat que nomment vos profils et passerelles SSH et SFTP
  enregistrés ;
- un certificat trouvé à côté d'une clé, sous la forme `<clé>-cert.pub` ;
- les clés d'hôte que vous approuvez, et vos règles `@revoked`.

Les profils et passerelles des sources partagées ne sont pas inclus.

## Constats

| Constat | Gravité |
|---|---|
| Clé faible (DSA, ou RSA de moins de 2048 bits) | Critique |
| Clé d'hôte approuvée qui est révoquée | Critique |
| Certificat nommé par un profil et expiré | Critique |
| Certificat trouvé à côté d'une clé et expiré, ou finissant sous 30 jours | Avertissement |
| Clé absente, illisible, de plus de 256 Ko, ou qui n'est pas une clé privée | Avertissement |
| Clé sans phrase secrète | Avertissement |
| Certificat nommé par un profil, absent ou qui ne se lit pas comme un certificat | Avertissement |
| Profil ou passerelle qui propose aussi les anciens algorithmes (politique crypto Compatible ancien) | Avertissement |
| Clé d'hôte RSA approuvée de moins de 2048 bits, ou clé DSA | Avertissement |

Un certificat abîmé ou trop gros trouvé à côté d'une clé n'a aucun constat : une connexion
l'ignore.

Une clé portée par une clé de sécurité (`sk-ssh-ed25519`, `sk-ecdsa`) n'a aucun constat.

## Non vérifié

Certaines choses ne peuvent pas être examinées. Elles sont comptées dans le résumé comme
"non vérifiées" : ni saines, ni en défaut.

- une clé ou un certificat sur un partage réseau ou un chemin de périphérique, jamais ouvert ;
- un hôte désigné dans `known_hosts` par un hachage ou un caractère générique ;
- un hôte approuvé par sa seule empreinte ;
- une clé chiffrée dont la force ne se lit pas sans sa phrase secrète.

Si les clés d'hôte approuvées ne peuvent pas être lues, l'analyse échoue et dit pourquoi.

## Export

**Exporter CSV** enregistre les constats à l'endroit choisi. Le fichier contient en clair les
noms de vos serveurs et leurs faiblesses : conservez-le en conséquence. Il ne contient aucun
chemin de fichier.
