[English version](SECURITY.md)

# Politique de sécurité

## Signaler une vulnérabilité

Signalez toute vulnérabilité suspectée par le signalement privé de GitHub :
[ouvrir un rapport privé](https://github.com/VBlackJack/Heimdall-rs/security/advisories/new).
Le rapport reste visible de vous et du mainteneur seulement, et le correctif se
discute dans ce même fil. N'ouvrez pas de ticket public pour une vulnérabilité
présumée.

Indiquez dans le rapport :

- la version ou le commit concerné ;
- les étapes de reproduction ;
- l'impact attendu ;
- tout journal pertinent, avec les identifiants et les noms d'hôtes expurgés.

## Où adresser le reste

| Sujet | Canal |
| --- | --- |
| Vulnérabilité présumée | [Signalement privé](https://github.com/VBlackJack/Heimdall-rs/security/advisories/new) |
| Bogue, plantage, régression | [Issues](https://github.com/VBlackJack/Heimdall-rs/issues) |
| Question, idée, retour d'usage | [Issues](https://github.com/VBlackJack/Heimdall-rs/issues) |

## Il n'y a pas de canal de messagerie

Ce projet ne publie aucune adresse de contact, et la messagerie n'est pas un
moyen pris en charge pour joindre le mainteneur. Les adresses qui apparaissent
dans les métadonnées de commit sont un artefact de la façon dont Git enregistre
la paternité, pas une invitation : elles ne sont pas relevées, et un message qui
y est envoyé ne reçoit pas de réponse. Utilisez l'un des canaux GitHub ci-dessus.

## Versions prises en charge

Les préversions servent aux essais et ne donnent lieu à aucun engagement de support. Un
correctif va dans `master` et dans une version ultérieure ; les versions plus anciennes ne
sont pas corrigées. L'application n'annonce pas les préversions : surveillez la
[page des releases](https://github.com/VBlackJack/Heimdall-rs/releases).

## Périmètre et mesures

Ce que fait cette version :

- **Secrets au repos** : les mots de passe enregistrés vont dans le coffre, un fichier scellé en AES-256-GCM sous une clé dérivée du mot de passe maître par Argon2id, ou, sans mot de passe maître, dans le magasin d'identifiants du système (Gestionnaire d'identification de Windows, Secret Service sous Linux). Windows Hello peut déverrouiller le coffre ; tout échec revient au mot de passe maître. Les secrets que le Heimdall C# protégeait par DPAPI ne sont jamais importés.
- **Modifications non enregistrées** : le texte d'un fichier de serveur ouvert dans l'éditeur intégré (y compris un fichier modifié avec sudo) est conservé en copie sur cet ordinateur tant qu'il n'est pas enregistré, pour qu'un verrouillage qui déconnecte, un plantage ou une coupure de courant ne le perde pas. Chaque copie est scellée en AES-256-GCM sous une clé aléatoire gardée dans le magasin d'identifiants du système (dans le coffre quand un mot de passe maître est défini), dans un dossier privé, et supprimée quand le texte est enregistré, abandonné ou l'éditeur fermé sans modification. Toute autre copie reste scellée sur le disque jusqu'à 7 jours, puis est supprimée ; sans magasin d'identifiants ni mot de passe maître, rien n'est conservé, et l'éditeur le dit.
- **Clés d'hôte et certificats** : une clé d'hôte SSH inconnue est montrée et demandée ; une clé changée ou une clé d'un autre algorithme refuse la connexion. Un certificat d'hôte SSH n'est accepté sans question que s'il est valide pour le serveur et signé par une autorité à laquelle vous avez fait confiance pour ce serveur ; sinon la clé qu'il porte est jugée comme une autre. Une clé marquée `@revoked` dans `~/.ssh/known_hosts`, lu à chaque démarrage, ou dans les règles de confiance est refusée, et un fichier de règles de confiance inutilisable refuse toute connexion SSH (voir [Certificats d'hôte et règles de confiance](docs/fr/host-certificates.md)). Un certificat FTPS ou VNC (VeNCrypt) auquel le système ne fait pas confiance n'est épinglé qu'une fois accepté, il est vérifié de nouveau à chaque connexion, et la décision est prise avant l'envoi de tout mot de passe ; une nouvelle clé déclenche l'alerte de clé changée. Le certificat d'un serveur RDP est épinglé en entier à la première acceptation, sans consulter d'autorité de certification, et une autre clé refuse la connexion. Sous Windows, l'import des données C# de cet ordinateur reprend les certificats RDP et FTPS que vous y aviez confirmés, sans leur clé, que le C# n'a pas enregistrée. Quand un tel serveur présente ensuite un autre certificat, même un simple renouvellement, RDP vous pose la question ; FTPS, sauf si le système fait confiance au nouveau, le refuse comme une clé changée tant que vous n'avez pas oublié l'ancien certificat. Sous Linux, ce dossier est une copie faite à la main : aucun de ses certificats n'est approuvé, et le résumé d'import les compte comme ignorés.
- **Algorithmes SSH** : une politique cryptographique, globale et par session ou passerelle. Moderne strict ne propose que les échanges de clés les plus forts et ne signe jamais en SHA-1 ; un fichier de politique inutilisable refuse toute connexion SSH (voir [Politique cryptographique SSH](docs/fr/ssh-crypto-policy.md)).
- **Exécution de processus** : les programmes de cet ordinateur sont lancés à partir d'un chemin et d'une liste d'arguments, jamais par une ligne de commande qu'un shell lit, à deux exceptions près. Un script batch que vous choisissez d'exécuter depuis l'explorateur de fichiers local est donné à `cmd.exe` par son chemin (un chemin contenant un guillemet, `%`, `!` ou un caractère de contrôle est refusé). Une session WinRM, certains outils Windows et la vérification de Credential Guard donnent à PowerShell une commande que Heimdall-rs écrit : le nom d'hôte est vérifié, et un nom de compte ou de service est mis entre guillemets pour être lu comme du texte. Une commande que vous configurez et qui lance elle-même un shell est lue par ce shell. Les programmes système que les outils lancent par le lanceur commun (`system_program`) sont désignés par leur chemin complet, dans le dossier du système, jamais cherchés dans le `PATH` ; la synchronisation Git de la bibliothèque de commandes n'autorise que les transports `https` et `ssh`, sans hooks.
- **Données importées** : une commande qui vient d'un import ou d'un fichier de sessions partagées ne s'exécute jamais avant votre confirmation (voir [Différences volontaires](docs/fr/migration-from-csharp.md#différences-volontaires)). Une session importée depuis la v2027.010101 n'est pas recherchée dans votre gestionnaire de mots de passe externe tant que vous ne l'autorisez pas ; la question montre l'entrée, l'hôte, le port, le compte et la passerelle. Les sessions importées avant ne sont pas retenues.
- **Partage de dossier** : en lecture seule, un jeton aléatoire de 256 bits par partage, l'adresse de bouclage par défaut et l'écoute sur toutes les interfaces à la fois refusée. Un lien, une jonction ou tout autre point d'analyse sous le dossier partagé n'est jamais servi ni suivi.
- **Journal de diagnostic** : les messages, la saisie et le texte du presse-papiers y sont journalisés sous des formes expurgées, et, au niveau de journal par défaut, la sortie des terminaux n'y est jamais écrite. La copie masquée de la sortie d'un terminal remplace les secrets que ses règles reconnaissent ; c'est une heuristique, à relire avant de partager le texte. Les transcriptions de session sont autre chose : désactivées par défaut, elles sont enregistrées quand vous les activez (dans les paramètres, dans un profil ou par le menu d'un onglet), ou quand un import les avait activées : un profil que l'import automatique des données C# de cet ordinateur apporte sous Windows, ou des réglages repris du C# ou de l'ancien Heimdall en PowerShell. Un profil importé d'un fichier que vous choisissez, ou sous Linux d'une copie du dossier C#, ne les active jamais de lui-même : il suit votre réglage, et le résumé d'import le dit. Les transcriptions gardent en clair ce qu'un terminal affiche, saisie comprise, avec tout mot de passe qui y est réaffiché, dans `logs/sessions` sous le dossier de configuration sauf si vous en choisissez un autre, lisibles par votre compte (et, sous Windows, par les administrateurs et le système), jusqu'à ce que vous les supprimiez ou fixiez une durée de conservation.
- **Sûreté mémoire** : `unsafe_code = "forbid"` pour tout l'espace de travail (`Cargo.toml`), sauf `heimdall-dragout` (le glisser-déposer du shell Windows) et `heimdall-titlebar` (les couleurs de la barre de titre), qui l'autorisent chacun dans un seul module. Les secrets que fournit la cryptographie sont effacés à leur libération. Les bibliothèques natives chargées sous Linux sont listées dans [docs/fr/native-libraries.md](docs/fr/native-libraries.md).
- **Dépendances** : `cargo-deny` s'exécute en CI avec `deny.toml` : avis de sécurité, licences, et aucune crate d'un registre ou d'un dépôt Git inconnu. Chaque avis ignoré indique sa raison et une date de réexamen.

Limitations connues :

- Les fichiers publiés ne sont pas signés (#454) : Windows SmartScreen avertit à leur sujet, et `SHA256SUMS.txt` montre seulement qu'un téléchargement est le fichier publié sur la page de la release, pas qui l'a construit.
- La connexion avec une clé RSA lue dans un fichier de clé utilise une version de la bibliothèque `rsa` touchée par RUSTSEC-2023-0071 (une faiblesse temporelle) ; la version corrigée n'est pas dans cette compilation. Préférez une clé Ed25519.
- Le coffre garde les secrets déchiffrés en mémoire tant qu'il est déverrouillé (#536).
- Sous la politique SSH Moderne strict, un serveur à clé RSA peut encore signer l'échange de clés en SHA-1 : la bibliothèque SSH ne le vérifie pas.
- Les tunnels restent ouverts pendant que l'espace de travail est verrouillé. Un tunnel proxy SOCKS5 ne demande aucune authentification : tout programme de cet ordinateur peut l'utiliser tant qu'il est ouvert.
- Aucun contrôle de révocation des certificats, ni OCSP ni CRL (#447).
- Le partage de dossier sert 16 connexions à la fois ; une nouvelle connexion prend la place de celle dont la requête se fait attendre depuis le plus longtemps, et elle est fermée quand toutes sont en cours de réponse. Son jeton est aussi accepté en paramètre `token` de l'adresse, il peut donc se retrouver dans l'historique d'un navigateur ou le journal d'un proxy, et hors de l'adresse de bouclage le trafic est du HTTP en clair.
