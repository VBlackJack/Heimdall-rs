[English version](../migration-from-csharp.md)

# Passer de Heimdall (C#) à Heimdall-rs

Heimdall-rs lit les données du [Heimdall](https://github.com/VBlackJack/Heimdall) C# et
garde le comportement du C# partout où c'est possible. Ce guide dit comment reprendre vos
connexions, ce qui ne passe pas, et les endroits où Heimdall-rs diffère volontairement.

## Importer vos connexions

1. Le Heimdall C# peut rester installé et garder ses données : Heimdall-rs ne fait que les
   lire.
2. Lancez Heimdall-rs. Tant qu'aucune session n'est enregistrée, la page d'accueil affiche
   **Importer des connexions**. Quand les données du C# sont trouvées (`servers.json`, et
   `settings.json` à côté, dans `%LOCALAPPDATA%\Heimdall`), le bouton les importe ; sans elles,
   il ouvre le sélecteur de fichier. La page d'accueil n'est plus affichée dès qu'une session
   est enregistrée.
3. Cliquez dessus. Une boîte de dialogue indique ce qui a été ajouté, mis à jour et laissé
   de côté, avec la raison pour chaque profil ignoré.

Vous pouvez aussi utiliser **Importer des sessions** dans l'arbre des sessions et choisir un
`servers.json` (ou un fichier exporté par le Heimdall C#). L'import de fichier lit aussi le
`settings.json` placé à côté.

Importer de nouveau est sans risque : un profil de même identifiant est mis à jour, pas
dupliqué.

Après un import des données C# sous Windows, la boîte de dialogue nomme aussi les profils dont
la **Journalisation des sessions** est sur **Activé** : leurs sessions sont enregistrées. Elle en
nomme cinq au plus, puis dit combien il en reste. Les sessions SFTP, les shells ouverts dans
PuTTY et les shells exécutés en administrateur ne sont pas enregistrés et ne sont pas nommés.
Rien n'est modifié.

### Remplacer un profil avec Importer des sessions

Dans l'aperçu d'un fichier Heimdall, **Remplacer** écrit le profil du fichier sur celui qui est
enregistré. Quand les deux utilisent le même protocole, ce qui est plus strict sur le profil
enregistré reste : la **Journalisation des sessions** sur **Désactivé**, l'authentification au
niveau du réseau, l'authentification stricte du serveur, et en VNC l'exigence de TLS et le refus
d'un serveur qui ne demande pas de mot de passe. Le résumé liste ce qui est resté comme
enregistré. Un profil RDP enregistré qui suit les valeurs par défaut est comparé tel qu'il se
connecte. Le profil remplacé a ensuite les valeurs propres du fichier et ne suit plus les valeurs
par défaut : un fichier C# donne toujours à chaque profil RDP ses propres valeurs.

### Ce qui est importé

| Élément | Remarques |
|---|---|
| Profils | SSH, SFTP, RDP, VNC, Telnet, FTP, WinRM, Citrix, shell local, et WEB. |
| Dossiers et couleurs | Chemins des dossiers et couleurs de la palette du C#. |
| Valeurs par défaut des dossiers | Copiées dans chaque profil à l'import (voir plus bas). |
| Passerelles SSH | Créées ou fusionnées ; un profil qui référençait une passerelle absente est signalé. |
| Chemin du certificat utilisateur SSH | Le chemin du certificat d'un profil et d'une passerelle est repris (voir [Certificats utilisateur SSH](ssh-user-certificates.md)). |
| Clés d'hôte SSH de confiance | Clés et empreintes sont reprises : les serveurs connus ne redemandent rien. |
| Certificats RDP et FTPS de confiance | Par le bouton **Importer des connexions**, sous Windows seulement : ceux que vous aviez confirmés dans le C# pour un profil RDP ou un serveur FTPS sont repris, et ces serveurs ne redemandent rien tant qu'ils gardent le même certificat. Avec un autre, RDP pose la question, et FTPS, sauf si le système lui fait confiance, refuse tant que vous n'avez pas oublié l'ancien. Un certificat RDP confirmé pour une adresse saisie à la main n'est pas repris. Sous Linux, aucun n'est approuvé. La boîte d'import les compte, ceux laissés de côté comme ignorés. |
| Connexions planifiées | Reprises avec leur planning. |
| Recherches de mot de passe externe | Une session importée n'est pas recherchée dans votre gestionnaire de mots de passe tant que vous ne l'autorisez pas, depuis son menu (**Confirmer la recherche d'identifiants...**) ou son éditeur. La confirmation du C# n'est pas lue : un fichier ne peut pas s'approuver lui-même. |
| Tunnels favoris | Repris, listés sur la page Tunnels. Les favoris inverses (`-R`) sont laissés de côté et comptés ; vous pouvez en enregistrer un de nouveau depuis la boîte Nouveau tunnel. |
| Préférences du C# | Présentées d'abord pour relecture, appliquées seulement si vous confirmez. Une préférence que vous avez déjà changée dans Heimdall-rs est conservée. |

Seul le bouton **Importer des connexions** reprend les clés et certificats de confiance et les
connexions planifiées du C# ; un fichier que vous choisissez par **Importer des sessions** ne
les apporte pas. Sous Linux, il n'en reprend aucun : le dossier C# y est une copie faite à la
main, qui n'a rien décidé sur cet ordinateur, donc ses clés d'hôte SSH, ses certificats RDP et
FTPS et ses connexions planifiées sont laissés de côté. Le bouton **Importer des connexions**
reprend aussi les préférences du C#, comme le fait un fichier **Exporter les paramètres** du C#
que vous choisissez par **Importer des paramètres...** sur la page **À propos**.

Les valeurs par défaut des dossiers fonctionnent autrement : le C# les résout à la
connexion, depuis le dossier du profil, le plus profond d'abord. Heimdall-rs les résout une
seule fois, à l'import, et écrit le résultat dans chaque profil. Modifier ensuite une valeur
par défaut de dossier dans le C# ne change pas les profils déjà importés : importez de
nouveau pour la reprendre.

Importer un fichier que vous avez choisi, y compris votre propre export C# ou `servers.json`,
réinitialise les réglages qui donnent à un hôte distant une prise sur cet ordinateur : le
transfert de l'agent SSH, le transfert X11 et la redirection RDP des lecteurs, de l'USB, de
la webcam et des ports série sont désactivés, et un chemin de clé, de certificat ou de fichier ICA sur un
partage réseau ou un périphérique est effacé. Un profil dont la **Journalisation des sessions** est
sur **Activé** arrive sur **Hériter** : ses sessions ne sont écrites en clair dans une transcription
que si votre propre réglage le demande. Un profil sur **Désactivé** le reste. Réimporter votre propre
export réinitialise donc ces réglages ; le résumé d'import les liste par profil, et vous les
réactivez dans le profil. Sous Windows, le bouton **Importer des connexions**, qui lit les données C# de cet ordinateur,
les conserve.

### Réimporter un fichier MobaXterm

Comme dans le Heimdall C#, une session MobaXterm est désignée par son dossier et son nom : le
même fichier relu donne les mêmes sessions, donc un second import fusionne dans le premier au
lieu d'ajouter chaque session une fois de plus. Une session retrouvée ne prend du fichier que ce
qui lui appartient (son nom, son hôte, son port, son compte et sa route par une passerelle ; en
SSH aussi l'indicateur SFTP, en RDP aussi la passerelle RD) et garde tout ce que vous avez réglé
depuis : son dossier, son fichier de clé, la compression, le transfert d'agent, le marquage en
favori, les étiquettes et l'ordre. Ses commandes après connexion restent telles qu'enregistrées,
et leur approbation tient tant que le fichier n'apporte pas une autre commande, qui redemande
alors l'accord. Une session absente du fichier n'est jamais supprimée, et le récapitulatif
compte ce qui a été ajouté, mis à jour et laissé tel quel.

Quand un réimport déplace une session vers un autre hôte, port, compte ou route, le mot de passe
enregistré pour elle est oublié, puisqu'il avait été saisi pour l'ancienne destination. Si le
coffre est verrouillé et que le mot de passe ne peut pas être vérifié, le récapitulatif le dit
et vous l'effacez vous-même.

Certains cas ajoutent encore une session :

- Une session renommée ou déplacée dans un autre dossier dans MobaXterm est une nouvelle
  session ici (l'identifiant vient du dossier et du nom).
- Les sessions importées de MobaXterm par les versions précédentes de Heimdall-rs ont des
  identifiants aléatoires : le premier réimport les ajoute une fois de plus, et vous pouvez
  supprimer les anciennes.
- Deux sessions de même dossier et de même nom dans un fichier n'entrent qu'une fois : la
  première est gardée et le récapitulatif nomme l'autre.
- Un fichier UTF-8 sans marque d'ordre des octets que le Heimdall C# a importé : le C# l'a lu
  en Windows-1252, Heimdall-rs le lit en UTF-8. Une session dont le dossier ou le nom contient
  des lettres accentuées reçoit donc un autre identifiant ici et entre une fois de plus.

Les fichiers mRemoteNG et RDCMan sont différents : chaque import donne un nouvel identifiant à
chaque session, comme le C#, donc importer deux fois le même fichier ajoute ses sessions deux
fois.

### Ce qui n'est pas importé

- **Les connexions HTTP et HTTPS de mRemoteNG.** Créez une session Web pour chacune.
- **Mots de passe, phrases secrètes, code PIN et autres secrets.** Le C# les protège avec
  Windows DPAPI, que seul ce compte Windows peut défaire. Saisissez chaque mot de passe de
  nouveau à la première connexion et enregistrez-le dans le coffre.
- **Le hachage du PIN, la clé HMAC, le jeton d'accès Git** et le secret de déverrouillage du
  fournisseur d'identifiants, parmi les préférences.
- Les chemins qui appartiennent à l'installation du C#, et les valeurs de préférences que
  Heimdall-rs ne lit pas. La boîte de relecture les nomme.

Les imprimantes RDP, les ports série, les cartes à puce, le microphone, la webcam, l'USB et
les moniteurs multiples sont conservés dans le profil, mais seule Connexion Bureau à distance
(`mstsc.exe`) s'en sert ; la boîte d'import les liste. La redirection X11 est importée pour les
terminaux SSH, pas pour les profils SFTP. Un fichier que vous choisissez désactive certains de
ces réglages (voir plus haut) ; sous Windows, le bouton **Importer des connexions** les laisse
comme ils étaient dans le C# : vérifiez-les avant de vous connecter.

## Différences volontaires

| Domaine | Heimdall-rs | Pourquoi |
|---|---|---|
| DEFAULTCREDS | Liste seulement les identifiants constructeur connus. N'essaie jamais de connexion. | Pas de verrouillage de comptes, pas de tentative de connexion non autorisée. |
| Route via (outils réseau) | Les outils TCP se connectent à travers une passerelle SSH, par canaux SSH uniquement. Aucune commande n'est exécutée sur la passerelle. Les outils qui demandent ICMP, ARP, sockets brutes ou UDP refusent de passer par une passerelle. | Une passerelle porte du TCP, pas ces protocoles, et y exécuter des commandes demanderait des droits que personne n'a demandés. |
| Scanner réseau | Les sous-réseaux plus larges que /22 sont refusés, et vous choisissez les hôtes trouvés à ajouter comme sessions. | Un balayage borné, et rien n'est enregistré sans votre choix. |
| Compression RDP | Le client RDP intégré compresse par défaut (jusqu'à RDP 6.1 XCRUSH), pour les profils où la compression est cochée, comme le client C#. **Compresser dans le client intégré**, dans les réglages, la désactive. | Si le serveur envoie des données que le client ne sait pas lire, la compression se coupe d'elle-même pour cette connexion et le client se reconnecte une fois sans elle. |
| Extras RDP | Une RD Gateway s'ouvre dans Connexion Bureau à distance (`mstsc.exe`). Les options que seul ce client honore (cartes à puce, imprimantes, microphone et autres) sont marquées "Client externe (mstsc.exe) uniquement" dans le profil. | Le client intégré ne les implémente pas encore. `mstsc.exe` n'existe que sous Windows. |
| NOTES | Les notes de travail sont des fichiers Markdown, éditées en texte brut ; une note peut être copiée en Markdown ou en page HTML. | Pas de moteur web embarqué. |
| DIAGRAM | Un éditeur de texte pour la source (Mermaid, Graphviz DOT, PlantUML, ASCII). Il ne dessine pas le diagramme : affichez-le dans un outil externe. | Pas de moteur web embarqué. |
| CERT | Lit aussi le certificat d'un serveur TLS 1.0 à 1.2, pour affichage seulement, avec un avertissement. Heimdall-rs ne négocie jamais ces versions pour une vraie connexion. | Permet d'inspecter et d'auditer d'anciens serveurs sans affaiblir aucune connexion. |
| Journalisation des sessions d'un profil importé | Un fichier que vous choisissez ou, sous Linux, le dossier C# n'active jamais de lui-même les transcriptions d'un profil : sa **Journalisation des sessions** passe de **Activé** à **Hériter**, et le résumé d'import liste le profil. Le C# la laisse activée. | Une transcription garde en clair ce qu'affiche le terminal, votre saisie comprise : l'enregistrer est votre décision. |
| Commandes importées ou partagées | Une commande qui vient de l'extérieur (import C# ou MobaXterm, fichier de sessions partagées) n'est jamais tapée avant que vous appuyiez sur **Exécuter et mémoriser** dans la confirmation, et chaque étape de ce genre est demandée à part : modifier une autre étape, un délai, l'ordre ou l'activation ne la rend pas fiable, et enregistrer le formulaire du profil non plus. L'approbation mémorisée d'une session partagée est liée au texte exact de la commande, à la destination (hôte, port, compte, passerelle) et au fichier partagé, et n'est pas mémorisée du tout pour une session dont le compte est demandé à la connexion. | Le C# approuvait les commandes importées à l'enregistrement du formulaire du profil, et un fichier partagé est modifié par d'autres personnes : une commande ne doit jamais s'exécuter parce qu'autre chose a été enregistré. |
| Programmes locaux et fichiers ICA importés | Un profil de shell ou de programme local qui vient d'un import ne s'exécute qu'une fois approuvé, et un profil Citrix importé qui désigne un fichier ICA demande avant son premier lancement, en montrant le fichier ; **Autoriser et lancer** approuve exactement ce fichier, et la question revient si le profil désigne un autre fichier. Enregistrer le formulaire d'un profil n'approuve une commande, un programme, un dossier, la case administrateur ou un chemin ICA que si vous l'y avez écrit ou modifié : un renommage, un déplacement de dossier ou tout autre champ n'approuve rien. Un profil Citrix enregistré par une version plus ancienne est demandé une fois. Le C# n'approuve que par **Autoriser l'exécution** sur l'avis ou sur la question posée à la connexion, jamais en modifiant le champ. | Une approbation nomme ce que vous avez vu. Saisir une nouvelle commande dans le formulaire est un acte délibéré, et le formulaire la montre entière ; ouvrir un profil pour le renommer n'est pas un accord pour ce qu'un import y a mis. |
| Mots de passe des sessions partagées | Le mot de passe d'une session partagée SSH, SFTP ou VNC peut être mémorisé sur cet ordinateur : cochez **Mémoriser ce mot de passe sur cet ordinateur** quand il est demandé (la case est décochée au départ). Il est conservé une fois que le serveur l'a accepté, dans le magasin d'identifiants du système ou dans le coffre, jamais dans les paramètres, un export, la copie hors ligne ni un journal. Il est classé par protocole, hôte, port et identifiant, pas par session : un fichier partagé qui déplace une session vers un autre serveur ou un autre compte ne trouve aucun mot de passe et il vous est redemandé. Un mot de passe refusé par le serveur est oublié, et **Oublier les mots de passe mémorisés** dans les sources partagées des paramètres oublie toute une source. Un bastion sur la route et les sessions RDP ne mémorisent rien. | Un fichier partagé est modifié par d'autres personnes : un mot de passe ne doit jamais suivre une session vers un serveur pour lequel il n'a pas été saisi. |
| Champ actif | La bordure du champ dans lequel vous saisissez fait 2 px, dans la couleur d'accent (jaune en contraste élevé). Le C# trace 1 px. | Le champ du clavier se repère d'un coup d'oeil, dans tous les thèmes. |
| Partage de dossier (liens) | Un lien symbolique, une jonction ou tout autre point d'analyse Windows (un espace réservé OneDrive, un fichier dédupliqué) sous le dossier partagé n'est jamais servi ni suivi. Le listing l'affiche avec la raison "non servi : lien Windows ou espace réservé cloud", une requête pour lui reçoit une page 403 qui dit la même chose, et la barre d'état compte les refus et montre le dernier chemin refusé jusqu'au lien (jamais ce qui se trouve en dessous, ni le contenu) ; sous un flot de requêtes le compte est un minimum. TFTP n'est pas porté. | Le serveur C# suivait les liens : un lien pouvait servir un fichier extérieur au dossier. Heimdall-rs les refuse tous, visiblement, sans appel natif. Pour partager un tel fichier, copiez-le dans le dossier partagé. |
| Arbre des sessions, noms longs | Quand un nom est plus large que la barre latérale, l'arbre défile horizontalement (une barre fine, visible seulement alors) et le nom reste entier. Le badge de passerelle garde la règle du nom d'abord : il reçoit ce que le nom laisse et disparaît sous 56 px. Le C# a désactivé sa barre horizontale le 2026-10-01 et termine un nom long par une ellipse. | Chaque caractère d'un nom reste accessible. |
| Thème par défaut | Une nouvelle installation, un fichier de paramètres sans thème ou un nom de thème inconnu démarre en Magellan. Le défaut du C# est Drakul. Un thème choisi est conservé, et un thème C# importé (Drakul compris) est conservé tel quel. **Rétablir** sur le thème revient à Magellan. | Décision du propriétaire du 2026-10-25. |
| Titre de la fenêtre | La fenêtre principale s'intitule toujours "Heimdall-rs", quel que soit l'onglet actif ; celle du C# s'intitule "Heimdall - Remote Access Control Center". Le titre propre à un terminal (posé par le shell) ne remplace jamais le nom de la session dans l'onglet, l'en-tête du volet ni la barre d'état, comme dans le C#. | Le nom visible reste "Heimdall-rs", jamais "Heimdall" seul, pour que les deux applications cohabitent ; l'écran d'accueil dit "Heimdall-rs" pour la même raison. |
| Copie dans le terminal | **Copier le texte dès qu'il est sélectionné** (paramètres Terminal) est activé par défaut ; le choix fait dans le C# n'est pas repris. Désactivé, le clic droit ou Ctrl+C copie la sélection puis la retire ; sans sélection, le clic droit colle et Ctrl+C va au shell. | Sélectionner suffit, comme dans PuTTY et MobaXterm ; les gestes de Windows Terminal restent à portée. |
| Paramètres | Chaque paramètre s'applique dès qu'il change. Il n'y a pas de barre **Enregistrer** / **Annuler les modifications** ; **Rétablir** sur un paramètre marqué **Modifié** rétablit celui-là, et **Valeurs par défaut** rétablit tous les onglets, langue et thème mis à part. | Volontaire : rien n'attend d'être enregistré, donc rien ne se perd en fermant la fenêtre. |
| Consoles web (profils WEB) | Ouvertes dans le navigateur du système, jamais intégrées à un onglet ; le C# les ouvre dans un onglet WebView2 intégré. Derrière une passerelle SSH, une console est jointe par un tunnel sur le réseau de bouclage de cet ordinateur, chaque console sur une adresse de bouclage qui lui est propre : le navigateur affiche alors cette adresse et le port du tunnel, pas le nom de la console, ce que remarque une console qui vérifie son propre nom, ou un certificat qui la nomme. Le "Ouvrir avec un programme externe" d'un profil C# (son programme et `WebExternalArguments`) n'est pas lu, et la boîte d'import nomme chaque profil dont le programme est laissé de côté. | Pas de moteur web embarqué. Une adresse propre à chaque console sépare les cookies de chacune dans le navigateur. |
| Citrix | Une application ou un bureau publié est lancé dans Citrix Workspace (son `storebrowse.exe` ou `SelfService.exe` sous Windows ; sous Linux, un fichier ICA est ouvert par `xdg-open`), et sa fenêtre reste celle de Citrix : elle n'est jamais intégrée. L'onglet montre le lancement et si le client Citrix (`wfica32.exe`) tourne. Le C# peut intégrer la fenêtre du client dans son onglet. L'intégration est suivie par l'issue #449. | Prendre la fenêtre d'un autre programme dans un onglet demande des appels Win32 que cette version ne fait pas. |
| Recherche de mise à jour | Un build compilé avec `HEIMDALL_RELEASE` (une version publiée) demande à GitHub la dernière version de Heimdall-rs et propose une version plus récente sous forme de lien vers sa page. Une préversion n'est jamais proposée : GitHub n'en compte aucune comme dernière version. Rien n'est téléchargé ni installé. Une version de développement ne cherche jamais. Le C# télécharge et installe un installeur vérifié. | L'installation depuis l'application attend des artefacts de version signés (issue #454). Une version de développement ne sait pas distinguer une version plus ancienne d'une plus récente. |
| Élévation du shell local | **Exécuter en tant qu'administrateur** sur un profil de shell local (Windows seulement) lance le shell dans une fenêtre à lui, par l'invite d'élévation de Windows, comme le mode "Fenêtre externe" (Runas) du C# ; l'onglet indique seulement où il tourne. Une invite refusée n'exécute rien : jamais un shell non élevé à sa place. Les modes Auto et gsudo du C#, qui gardent le shell élevé dans l'onglet, sont importés en **Exécuter en tant qu'administrateur**, et la boîte d'import nomme chaque profil élevé, Runas compris ; None reste non élevé. gsudo dans l'onglet est l'issue #448. | Windows ne rend aucun processus à suivre pour un lancement élevé : le shell ne peut pas vivre dans un onglet sans un assistant comme gsudo, qui n'est pas encore porté. |
| Politique sur la vérification des serveurs en arrière-plan | Les deux lisent `SessionHealthMonitor` (`REG_DWORD`) sous `HKLM\Software\Policies\Heimdall` : 0 désactive la vérification, 1 ou l'absence de valeur ne restreint rien. Heimdall-rs la laisse aussi désactivée quand la valeur ou la clé ne peut pas être lue, ou contient autre chose. Elle est lue au démarrage ; "Tester l'accessibilité" reste disponible. Une commodité, pas une barrière de sécurité. | Un veto mal écrit ne doit pas passer pour une absence de veto. |
| Lecteurs d'écran | Pas de prise en charge des lecteurs d'écran : iced, la boîte à outils qui dessine Heimdall-rs, n'expose pas encore d'arbre d'accessibilité, donc aucun contrôle n'a de nom qu'un lecteur d'écran puisse lire. **Ctrl+Maj+A** copie dans le presse-papiers ce que la barre d'état a dit récemment, pour qu'un lecteur d'écran le lise. Le clavier passe d'un contrôle à l'autre, un thème à contraste élevé est pris tant que le contraste élevé de Windows est actif, et la réduction des animations de Windows arrête le clignotement du curseur et la pulsation du point d'onglet. Le C# est WCAG 2.1 AA grâce à UI Automation (noms accessibles, régions dynamiques). | Une limite de la boîte à outils, pas un choix. |
| Paramètres de temporisation | Les délais, attentes et nombres de tentatives que le C# expose en près de trente paramètres (`ExternalToolTimeoutMs`, `HostKeyProbeTimeoutMs`, `TelnetConnectTimeoutMs`, `TunnelRetryDelayMs`, `SftpUploadDebounceMs`, `SharedSourceReloadRetryCount`, `ProcessKillTimeoutMs`, `SleepPreventionIntervalSeconds` et autres) sont des valeurs fixes dans Heimdall-rs. Un import de paramètres C# ne les lit pas : la relecture d'un fichier produit par **Exporter les paramètres** du C# liste chacun comme sans équivalent ici, et depuis `settings.json` ils sont laissés de côté sans ligne. Les tentatives de reconnexion de tunnel (`TunnelAutoReconnectMaxAttempts`) font exception : un paramètre ici, repris à l'import. L'intervalle du moniteur de santé serveur (`SshHealthMonitorIntervalSeconds`) est lui aussi un réglage, repris à l'import. | Pas encore exposés : l'issue #499 décide lesquels deviennent des paramètres. |
| Bibliothèque de commandes, suppressions | Supprimer une action ou un runbook est mémorisé dans un fichier `_deleted.json` à la racine du dépôt Git, dans la forme qu'écrit le C#, pour que la suppression atteigne les autres ordinateurs. Le fichier est fusionné par union et ses entrées n'expirent jamais avec l'âge ; un élément modifié après sa suppression est conservé et retire la suppression au push suivant. Les deux applications ne partagent pas la même disposition de synchronisation (le C# écrit une arborescence de dossiers, Heimdall-rs un seul `command-library.json`) : un dépôt par application, et mettez à jour tous les clients Heimdall-rs qui partagent une bibliothèque. Voir [Bibliothèque de commandes : synchronisation Git](command-library-git-sync.md#suppressions). | Une suppression faite sur un ordinateur n'est pas défaite par la synchronisation suivante d'un autre. |
| Lignes de journal | Chaque ligne du journal passe par un filtre qui masque les secrets (mots de passe, jetons, clés, identifiants dans une URL) et les dossiers personnels ; le C# ne masque que les dossiers personnels. Dans les parties RDP, transfert de fichiers et TLS, une ligne désigne une connexion par un identifiant court et un genre, comme le C#, jamais par l'hôte, un chemin ou le texte d'une erreur. Les autres parties de l'application ne sont pas encore converties. | Un journal joint à un rapport ne doit révéler ni hôte, ni chemin, ni secret. |
| Une clé sur plusieurs serveurs | Dans l'outil des clés autorisées, "Rechercher sur plusieurs serveurs" : cochez des sessions SSH connectées et cherchez une clé. Il ne fait que lire ; "Ouvrir" affiche les clés d'un serveur, où se fait le retrait. | Seul le compte de chaque session est vu : ni les fichiers système, ni AuthorizedKeysCommand, ni les certificats. |
| Certificats utilisateur SSH | Un certificat qui expire dans 7 jours ou moins est signalé comme bientôt expiré ; le C# le dit à 30 jours. Les formulaires de profil et de passerelle montrent une pastille avec ce qui a été trouvé dans le certificat. Un certificat qu'un agent SSH détient pour la clé est aussi proposé, et un certificat nommé sur le profil pour une autre clé arrête la connexion. Voir [Certificats utilisateur SSH](ssh-user-certificates.md). | Un certificat dont toute la fenêtre fait 7 jours ou moins n'est jamais signalé comme bientôt expiré. |
| Import d'une configuration OpenSSH, route perdue | Un hôte dont la route ne peut pas être importée (`ProxyCommand`, `ProxyJump` avec un jeton ou une syntaxe incorrecte, une valeur vide, boucle, plus de cinq passerelles, ou l'un de ces cas sur le premier serveur de rebond) est listé non coché, sa chaîne de passerelles indique **Route non importée : connexion directe**, et **Tout importer** ne le coche pas. Vous pouvez le cocher à la main. Le C# l'importe coché. | Un hôte prévu pour être atteint à travers un autre ne doit pas être joint directement sans que vous le demandiez. |
| Import d'une configuration OpenSSH, ce qui est lu | Tout bloc `Host` qui correspond à un hôte s'applique à lui, blocs à motif compris, un second bloc pour le même nom est fusionné, `Motclé=valeur` est lu, un hôte atteint par deux chaînes différentes, ou avec deux fichiers de clé, a deux passerelles, une redirection partagée par plusieurs hôtes est dite une fois, et un fichier qui dépasse des limites fixes est refusé en entier. Voir [Importer une configuration OpenSSH](openssh-import.md). | Un hôte reçoit les réglages que `ssh` utiliserait lui-même, et un fichier ne peut pas coûter un travail sans limite. |
| Import d'une configuration OpenSSH, route cachée | Un hôte est listé non coché, avec la mention **Route peut-être incomplète : vérifiez votre fichier**, quand un `ProxyJump` ou un `ProxyCommand` peut venir de lignes non importées, pour lui ou pour son premier hôte de rebond : un bloc `Match`, un `Include` refusé ou placé dans un bloc, une ligne dont le mot-clé n'est pas lu, une ligne `Host` illisible, ou des noms lus une seconde fois (`CanonicalizeHostname`, `Match final` ou `canonical`, un `HostName` dans un bloc `Match`). **Tout importer** ne le coche pas. | Une route qui n'a pas été lue ne doit pas devenir une connexion directe sans que vous le demandiez. |
| Certificats d'hôte SSH et règles de confiance | Une autorité de certification importée n'est approuvée qu'après que vous l'avez cochée. Les clés révoquées de `~/.ssh/known_hosts` sont copiées à chaque démarrage, et les connexions SSH attendent cette copie. Une clé révoquée pour un serveur n'est importée comme approuvée pour aucun autre. Un fichier de règles inutilisable refuse toute connexion SSH. Voir [Certificats d'hôte et règles de confiance](host-certificates.md). | Une révocation ne doit jamais être manquée, et approuver une autorité est votre décision. |
| Clé d'agent SSH par session | Le formulaire de profil et celui de passerelle proposent le même choix d'une clé d'agent, mais la clé choisie dans le C# n'est pas reprise par l'import : choisissez-la de nouveau. Voir [Une clé d'agent SSH par session](ssh-agent-key.md). | Aucun import n'apporte un choix de clé. |
| Déploiement d'une clé publique | "Déployer une clé publique SSH...", dans le menu d'onglet d'un shell connecté et dans le menu d'un serveur de l'arbre, ouvre l'outil Clés autorisées sur cette session ; la clé vient d'un fichier `.pub` ou d'un agent SSH, et l'ajout est d'abord demandé. L'entrée n'est proposée que tant qu'une session du serveur est connectée. | La clé est écrite par la session que vous avez déjà approuvée, jamais par une seconde connexion. |
| Conformité SSH hors ligne | "Analyser le parc" dans l'Auditeur de clé SSH, sans score ni constat sur les mots de passe enregistrés ; ce qui ne peut pas être examiné est compté comme non vérifié. Voir [Analyse de conformité SSH hors ligne](ssh-compliance-scan.md). | Un score chute avec la taille du parc, et repérer les mots de passe enregistrés suppose de lire des secrets. |
| Audit de plusieurs serveurs SSH | Dans l'audit de serveur SSH, "Plusieurs serveurs" : cochez des sessions SSH et SFTP enregistrées ou saisissez des lignes `hôte[:port]`, vérifiez chaque route, puis démarrez. Rien n'est sondé avant Démarrer, 200 serveurs au plus. Chaque résultat est comparé au premier de l'onglet ; aucune référence n'est écrite sur le disque, et le lot s'exporte en CSV seulement. | Le C# sonde tous les serveurs enregistrés en un clic et écrase sa référence à chaque exécution. |
| Clés de l'agent SSH | L'Auditeur de clé SSH liste ce que chaque agent détient, retire une clé et vide un agent, chaque fois après une question. L'ajout d'une clé à un agent n'est pas proposé. | Ajouter une clé suppose de manipuler une clé privée et sa phrase de passe. |
| Moteur SSH | SSH passe par le moteur intégré, ou par PuTTY pour un profil réglé sur le client externe. Le C# peut aussi lancer le `ssh.exe` externe (OpenSSH pour Windows) ; ce moteur n'est pas porté, et les fonctions d'un environnement d'entreprise (certificats utilisateur, et clés de sécurité détenues par un agent SSH) sont intégrées au moteur intégré. | Pas de second moteur OpenSSH à sécuriser et à tester ; le moteur intégré est le même sous Windows et sous Linux. |

## Pas encore porté

- **Révocation d'une clé sur de nombreux serveurs à la fois** (la révocation en masse du C#) : non reprise, par décision. Les clés se retirent un serveur à la fois ; "Remplacer une clé sur ce serveur" ajoute la nouvelle clé, prouve qu'elle se connecte, puis retire l'ancienne.
- **Politique cryptographique SSH, ce qui n'est pas repris** : Heimdall-rs a les trois niveaux, mais l'import ne reprend que le niveau strict, des sessions et des passerelles de ce poste. Les niveaux anciens et le niveau strict d'une passerelle d'un fichier choisi sont listés comme non repris. Le niveau global des paramètres n'est pas importé : l'import de sessions et la migration des données de ce poste le laissent de côté sans le dire, et la relecture d'un fichier produit par **Exporter les paramètres** du C# le nomme parmi les réglages non importés. L'export n'écrit pas les niveaux. Voir [Politique cryptographique SSH](ssh-crypto-policy.md). Pas encore d'issue.
- **Outil Notes** : les notes se créent, se modifient, se recherchent, se suppriment et se copient. Renommer, dupliquer, ranger en dossiers, trier, partir d'un modèle, lier des notes entre elles et exporter vers un fichier ne sont pas portés. Pas encore d'issue.
- **Sources partagées dans l'arbre** : chaque source est une liste à plat de ses sessions. Ses dossiers ne sont pas affichés, et ni la recherche de l'arbre ni la Connexion rapide ne trouvent ses sessions. Pas encore d'issue.
- **Bibliothèque de commandes** : les exemples et les liens de documentation ne sont pas affichés, et il n'y a pas de synchronisation au démarrage. Pas encore d'issue.
- **Couper, puis Coller sur un autre serveur** : seule la copie va d'un serveur à un autre ; un élément coupé reste sur son serveur. Pas encore d'issue.
- **Barre d'onglets** : un onglet glissé ne va pas à la fin quand il est lâché sur la partie vide, et la barre ne défile pas pendant le glissement. Pas encore d'issue.
- **Audit SecNumCloud** : la signature SMB, les communautés SNMP, SPF/DKIM/DMARC et CAA ne sont pas vérifiés. Pas encore d'issue.
- **Variables SetEnv** d'une session : l'import indique quelles sessions en avaient, sans en garder le texte. Pas encore d'issue.
- **Commande de démarrage SSH** comme réglage à part : l'import en fait la première étape après connexion de la session, saisie une fois que vous l'approuvez. Elle est laissée de côté, et signalée, pour une session ouverte dans PuTTY et pour une commande qui ne tient pas sur une ligne de 1024 caractères au plus sans tabulation. Une session SFTP n'a pas de commande de démarrage.
- **Privilege Launcher** (`PRIVLAUNCH`) : le C# a 59 outils, cette version a les 58 autres. Avec le gestionnaire d'`authorized_keys`, une entrée de menu dans le C# et un outil ici, cette version en a 59 aussi. Une entrée d'outil C# pour lui est importée et conservée, et l'ouvrir indique que l'outil n'est pas dans cette version. Pas encore d'issue.
- **Recipes** (outils de programmes définis par l'utilisateur, côté C#) : non portés, par décision. Le C# les restreint avec les permissions de fichiers Windows et des objets de travail, qui demandent des appels natifs que cette version ne fait pas, et il n'existe pas de règle équivalente sous Linux. Les lanceurs d'outils externes sont disponibles.
- **Lecteur asciinema (`.cast`)** : non porté, par décision. Heimdall-rs ne rejoue pas un enregistrement dans l'application ; ouvrez un fichier `.cast` dans un lecteur externe.
- **Nouvel essai en root avec consentement** (le réglage du C# qui propose de répéter en root une opération de fichier refusée : Ask, Automatic, Never) : non porté, par décision. L'accès root du panneau de fichiers passe uniquement par le mode sudo, que vous activez vous-même ; `SftpSudoFallbackMax` n'est pas lu.
- **Projets**, regroupement des profils par projet : issue #498.
- **Paramètres de temporisation** (voir le tableau), hors les tentatives de reconnexion de tunnel et l'intervalle du moniteur de santé serveur : issue #499.
- **TFTP** dans le partage de dossier : issue #494.
- **Détection de Sysinternals, NirSoft et NanaRun** parmi les outils externes : issue #450.
- **Client RDP intégré** : cartes à puce (#443), RD Gateway (#444), microphone (#445) et imprimantes (#446). D'ici là, voir "Extras RDP" dans le tableau.
- **Contrôle de révocation des certificats** (OCSP, CRL) pour RDP, FTPS et VeNCrypt : issue #447.

## Utiliser un profil séparé pour tester

Toute version accepte `--data-dir <chemin complet>` : Heimdall-rs garde alors sa
configuration et ses données sous ce dossier, et tourne à côté de votre propre instance sans
jamais toucher à ses profils ni à ses identifiants. Sans mot de passe maître, les mots de passe
qu'il enregistre ne sont pas dans le dossier mais dans le magasin d'identifiants du système,
dans des entrées dont le nom contient `Heimdall-rs-data-` : supprimez-les là quand vous supprimez le dossier.
Servez-vous-en pour essayer d'abord l'import sur une copie de vos données. Voir
[`--data-dir` dans une version normale](test-data-folder.md#--data-dir-dans-une-version-normale).
