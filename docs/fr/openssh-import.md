[English version](../openssh-import.md)

# Importer une configuration OpenSSH

Heimdall lit votre configuration du client OpenSSH (en général `~/.ssh/config`) et crée un
profil SSH par hôte, avec les passerelles SSH que son `ProxyJump` demande. Cette page dit ce
qui est lu, ce qui est laissé de côté, et pourquoi un hôte peut arriver non coché.

## Comment importer

1. Au-dessus de l'arbre des sessions, ouvrez **Autres actions**.
2. Choisissez **Importer une config OpenSSH...**. La boîte de dialogue s'ouvre dans `~/.ssh`
   et propose `config`.
3. Vérifiez l'aperçu : **Alias**, **HostName**, **Port**, **Utilisateur**, **IdentityFile**,
   **Chaîne de passerelles** et **Statut**.
4. Cochez les hôtes voulus. Les nouveaux sont déjà cochés, sauf ceux laissés non cochés à
   cause de leur route (voir plus bas). **Tout importer** coche les autres et ne touche pas à
   ceux-là.
5. Appuyez sur **Importer**.

Un hôte dont le nom est déjà celui d'un profil (majuscules ou minuscules) affiche
**Doublon**. Il n'est pas importé, même coché : le profil existant n'est pas modifié.
**Tout importer** coche quand même cette ligne, et l'import l'ignore ensuite.

Sous la liste, **Diagnostics** dit ce qui a été laissé de côté ou lu autrement, avec la
ligne du fichier (et le nom du fichier pour un fichier inclus).

## Ce qui est lu

### Les lignes qui s'appliquent à un hôte

Comme OpenSSH, Heimdall donne à un hôte toutes les sections qui le concernent, dans l'ordre
du fichier, et garde **la première valeur de chaque réglage** :

- le bloc `Host` de l'hôte ;
- toute autre ligne `Host` dont le motif correspond à son nom, `Host *` compris ;
- les lignes placées avant le premier `Host`.

Mettez donc les blocs précis en premier et les valeurs par défaut à la fin, comme pour
`ssh`.

| Sur une ligne `Host` | Effet |
|---|---|
| Un nom simple | Un profil par nom. |
| `*` (des caractères), `?` (un caractère) | Aucun profil. Les lignes s'appliquent aux noms qui correspondent. |
| `!motif` | Un nom qui lui correspond ne reçoit rien de cette ligne. |
| Motifs | Comparés avec la casse : `Web*` ne correspond pas à `web1`. |
| Le même nom dans un second bloc | Un seul profil. Les deux blocs sont lus. |
| Le même nom écrit avec une autre casse | Un seul profil, et le diagnostic dit **Alias dupliqué dans le fichier ignoré**. |

`LocalForward` fait exception à la "première valeur" : chaque ligne concernée ajoute sa
redirection.

### Le découpage des lignes `Host` et `Include`

Comme OpenSSH les découpe :

- les noms sont séparés par des espaces ou des tabulations ;
- des guillemets simples ou doubles groupent un nom qui contient une espace ;
- une barre oblique inverse échappe un guillemet ou une barre oblique inverse, et une espace
  hors guillemets ;
- `#` ne commence un commentaire que là où un nom commencerait.

Un guillemet laissé ouvert est signalé : **Ligne non lue, un guillemet n'est pas fermé**.
Pour une ligne `Host`, tout son bloc est alors sauté. Une marque d'ordre des octets au début
d'un fichier est ignorée.

Une ligne dont le mot-clé contient un guillemet, comme `Ho"st"`, ou commence par `=`, n'est
pas lue : elle est listée comme **Directive inconnue ignorée**, et les lignes suivantes sont
sautées jusqu'au prochain `Host` ou `Match`.

### `Include`

`Include` est suivi quand il est placé **avant la première ligne `Host` ou `Match`** d'un
fichier. Dans un bloc, il n'est pas suivi, et le diagnostic le dit.

| Refusé ou limité | Pourquoi |
|---|---|
| Un chemin réseau, ou un nom de périphérique sous Windows | L'ouvrir pourrait envoyer vos identifiants ailleurs. |
| Un lien (lien symbolique, jonction) | Il pourrait mener n'importe où. |
| Un nom avec `%` ou `${` | OpenSSH les remplace ; Heimdall non, et ne devine donc pas. |
| Un chemin hors du dossier du fichier choisi et de votre dossier personnel | Seuls ceux-là sont de confiance. |
| Sous Linux, un fichier d'un autre utilisateur, ou modifiable par d'autres | OpenSSH le refuse aussi. |
| Un fichier illisible, ou qui n'est pas un fichier | Son contenu est inconnu. |
| `~utilisateur/`, le dossier personnel d'un autre | Il n'est pas cherché. |
| Plus de 4 niveaux, 32 fichiers ou motifs (un motif qui ne correspond à rien compte), ou 2 Mio au total | Une limite. |

- Un chemin relatif part du dossier du fichier choisi.
- `*` ou `?` ne fonctionnent que dans le nom du fichier, pas dans un nom de dossier.
- Un fichier qui n'existe pas est ignoré, comme le fait OpenSSH. Un motif qui ne correspond
  à aucun fichier est signalé.

Les blocs `Match` ne sont pas lus, et le diagnostic le dit (**Bloc Match non lu**).

## Options : gardées, signalées, ignorées

| Option | Ce qui se passe |
|---|---|
| `HostName` | Gardé. `%h` (le nom) et `%%` sont remplacés. Toute autre substitution `%` : **l'hôte est laissé de côté**, et c'est dit. Une valeur de plus de 255 octets après remplacement laisse aussi l'hôte de côté : "HostName est trop long une fois développé". Sans `HostName`, le nom sert d'adresse, et c'est dit. |
| `Port` | Gardé. Une valeur hors de 1 à 65535 devient 22, et c'est dit. |
| `User` | Gardé. |
| `IdentityFile` | Le premier est gardé. Un `~` au début devient votre dossier personnel, et c'est dit. Les autres substitutions comme `%d` ou `%u` sont gardées telles quelles, et c'est dit : vérifiez le chemin importé. `IdentityFile none` ne donne aucune clé, mais un `IdentityFile` plus loin en donne une. |
| `CertificateFile` | Gardé pour un hôte si c'est un chemin absolu sans substitution `%` (sauf `%%`). Sinon abandonné, et c'est dit. Non importé pour un serveur de rebond (voir plus bas). |
| `ProxyJump` | Devient une chaîne de passerelles SSH (voir plus bas). |
| `ProxyCommand` | Non importé, et c'est dit. |
| `RemoteCommand` | Devient la première étape après connexion du serveur, saisie une fois que vous l'approuvez. `%%` devient `%` ; les autres substitutions comme `%h` sont gardées telles quelles, et c'est dit. `none` ne saisit rien. Une commande de plus de 1024 caractères ou contenant une tabulation n'est pas importée, et c'est dit. |
| `LocalForward`, `DynamicForward`, `RemoteForward` | Voir plus bas. |
| `Match` | Non lu, et c'est dit. |
| Toute autre option (`ForwardAgent`, `Compression`, ...) | Ignorée, listée comme **Directive inconnue ignorée**. |

`HostName`, `User` et `Port` sont découpés comme `ssh` les découpe : les guillemets sont lus,
une barre oblique inverse échappe (`CORP\\bob` vaut `CORP\bob`), et seul le premier mot
compte. Un chemin garde ses barres obliques inverses.

**Les mots de passe et les phrases de passe ne sont jamais importés.** Saisissez-les à la
première connexion.

Un chemin de clé ou de certificat **sur un partage réseau ou un périphérique est effacé**,
pour qu'un fichier ne puisse pas faire contacter un partage à cet ordinateur. Un fichier de
clé qui n'existe pas est gardé et compté comme avertissement dans le résumé.

## Serveurs de rebond (`ProxyJump`)

`ProxyJump [utilisateur@]hôte[:port]`, avec plusieurs hôtes séparés par des virgules,
devient une chaîne de passerelles SSH. Un serveur de rebond peut aussi s'écrire
`ssh://[utilisateur@]hôte[:port]`, et une adresse peut être entre crochets
(`[fe80::1]:22`).

- Chaque serveur de rebond est lu comme un hôte : `HostName`, `Port`, `User` et
  `IdentityFile` viennent des sections qui correspondent à son nom. Un utilisateur ou un
  port écrit dans `ProxyJump` l'emporte. Ses redirections de ports ne sont pas importées.
- Le `CertificateFile` d'un serveur de rebond n'est **pas importé** : sa passerelle n'en
  reçoit aucun. L'aperçu le dit, une fois pour chaque ligne concernée : "Le certificat d'un
  serveur de rebond n'est pas importé : indiquez-le sur sa passerelle SSH." Rien n'est dit
  quand le fichier est l'`IdentityFile` suivi de `-cert.pub` : Heimdall trouve celui-là de
  lui-même à côté de la clé.
- Le `ProxyJump` du **premier** serveur de rebond est ouvert avant lui, comme le fait
  OpenSSH. Le `ProxyJump` d'un serveur suivant n'est pas lu.
- Une chaîne compte au plus **cinq** passerelles.
- Une passerelle existante est réutilisée quand l'hôte, le port, le compte et la passerelle
  précédente sont les mêmes. L'aperçu dit **réutilise la passerelle existante**. Ses
  réglages restent les siens.
  Quand plusieurs conviennent, celle qui a le même fichier de clé est prise d'abord.
- Deux passerelles créées par le même import n'en font une que si elles ont aussi le même
  fichier de clé.
- `ProxyJump` et `ProxyCommand` partagent un seul réglage : le premier des deux qui est lu
  décide de la route, `none` compris. Après `ProxyJump none` ou `ProxyCommand none`, l'autre
  n'est pas utilisé et l'hôte se connecte directement. `none` entre guillemets, ou suivi d'un
  commentaire, n'est pas `none` : la route n'est pas importée.

## Les hôtes laissés non cochés à cause de leur route

Dans les deux cas, la route voulue par le fichier n'est peut-être pas celle que Heimdall
prendrait : il ne choisit donc pas l'hôte à votre place. **Tout importer** laisse la ligne.
Vous pouvez la cocher à la main.

### Route non importée

La ligne affiche **Route non importée : connexion directe** à la place de la chaîne de
passerelles. Cela arrive quand l'hôte, ou son premier serveur de rebond, a :

- un `ProxyCommand` autre que `none` ;
- un `ProxyJump` ou un `ProxyCommand` à la valeur vide ;
- un `ProxyJump` avec un `ProxyCommand` dans le même bloc ;
- une substitution `%` dans `ProxyJump` ;
- un `ProxyJump` illisible : entre guillemets, avec des espaces, ou une adresse IPv6 sans
  crochets (ou dans une adresse `ssh://`) ;
- une chaîne qui revient sur elle-même ;
- plus de cinq passerelles.

**Que faire :** cochez l'hôte, puis ajoutez une passerelle au profil.

### Route peut-être incomplète

La ligne affiche **Route peut-être incomplète : vérifiez votre fichier**. Des lignes non
importées peuvent donner une route à l'hôte, ou changer celle qu'il a :

- un bloc `Match` qui contient un `ProxyJump`, un `ProxyCommand` ou un `Include`. Avec des
  critères `host` ou `originalhost` seuls, il concerne les hôtes qu'il nomme ; sinon
  n'importe quel hôte ;
- un `Include` placé dans un bloc `Host` ou `Match` : n'importe quel hôte ;
- un `Include` refusé, ou avec un guillemet laissé ouvert : n'importe quel hôte. Cela couvre
  un fichier illisible et `~utilisateur/` ;
- une ligne `Host` illisible, quand son bloc contient un `ProxyJump`, un `ProxyCommand`, un
  `HostName` ou un `Include` : n'importe quel hôte ;
- une ligne dont le mot-clé n'est pas lu (voir plus haut) : n'importe quel hôte ;
- des noms que `ssh` lit une seconde fois, quand le fichier contient une route quelque part :
  n'importe quel hôte. C'est le cas avec `CanonicalizeHostname` réglé sur autre chose que
  `no`, avec `Match final` ou `Match canonical`, ou avec un `HostName` dans un bloc `Match`.

La place de ces lignes dans le fichier ne compte pas, et `ProxyJump none` ou
`ProxyCommand none` sur l'hôte n'enlève pas la mention.

Un hôte qui a ses propres passerelles est marqué aussi quand de telles lignes nomment son
**premier** serveur de rebond. La ligne affiche alors ce texte à la place de la chaîne de
passerelles.
Cocher un hôte marqué importe la chaîne qu'il a, ou une connexion directe s'il n'en a pas.

**Que faire :** regardez ces lignes. Si l'hôte est atteint comme le dit le fichier,
cochez-le. S'il passe par un autre hôte, déplacez le `ProxyJump` dans un bloc `Host` et
importez de nouveau, ou cochez l'hôte et réglez sa passerelle dans le profil.

Si un serveur de rebond a un `HostName` avec une substitution que Heimdall ne peut pas
remplacer, ou de plus de 255 octets, l'hôte qui passe par lui est **absent** de la liste.

## Redirections de ports

| Option | Gardé |
|---|---|
| `LocalForward` | Chaque ligne valide. La même redirection deux fois compte une fois. |
| `DynamicForward` | Le premier, comme port SOCKS. |
| `RemoteForward` | Le premier dont la cible est un port, ou un port de cet ordinateur (`localhost`, une adresse de bouclage). Heimdall vous demande une confirmation avant de l'ouvrir, à la première connexion. |

Ce qui est laissé de côté est dit avec sa ligne.

**Adresse d'écoute.** Pour `LocalForward` et `DynamicForward`, Heimdall n'écoute que sur
cet ordinateur (l'adresse de bouclage).

- Un `LocalForward` avec `localhost`, `127.0.0.1` ou `::1` est gardé.
- Une adresse d'écoute de `LocalForward` qui est `*`, un autre nom d'hôte ou une autre
  adresse IP, ou qui est vide (`:8080`), est remplacée par l'adresse de bouclage, et c'est
  dit.
- L'adresse d'écoute d'un `DynamicForward` est abandonnée, et c'est dit quand elle n'est pas
  de bouclage.
- L'adresse d'écoute d'un `RemoteForward` est abandonnée, et c'est dit quand elle n'est pas
  de bouclage : le serveur décide où il écoute.

**Une redirection dans `Host *`, un bloc à motif ou une ligne `Host` à plusieurs noms** peut
s'appliquer à beaucoup d'hôtes. Le
diagnostic le dit une fois, avec le nombre d'hôtes : chacune de leurs sessions ouvre cette
écoute.

## Limites d'un fichier

Un fichier qui dépasse l'une de ces limites n'importe **rien**. L'aperçu dit
**Ce fichier dépasse une limite de l'import (lignes, noms ou leur longueur, hôtes, motifs,
redirections ou chaînes de passerelles) : rien n'en est importé**.

| Limite | Valeur |
|---|---|
| Lignes, fichiers inclus comptés | 100 000 |
| Longueur d'une ligne | 8 192 octets |
| Hôtes | 10 000 |
| Motifs sur les lignes `Host` | 20 000 |
| Longueur d'un nom ou d'un motif sur une ligne `Host` | 255 octets |
| Lignes `LocalForward` | 1 000 |
| Redirections `LocalForward` une fois données à chaque hôte | 100 000 |
| Passerelles de toutes les chaînes, comptées pour chaque hôte | 20 000 |
| Lignes non lues pouvant contenir une route, et motifs de leurs lignes `Match` | 1 000 |

Un fichier est aussi refusé quand la comparaison de chaque nom avec chaque motif serait trop
longue. Le fichier choisi doit être un fichier ordinaire d'au plus 2 Mio, lisible en texte
UTF-8. Les limites de `Include` (profondeur, nombre de fichiers) ne refusent que le fichier
concerné.

L'aperçu affiche au plus 1 000 remarques, les avertissements d'abord, puis dit combien il en
reste : "N autres remarques ne sont pas affichées".

## Limites connues

- Le `ssh_config` du système n'est pas lu, seulement le fichier choisi et ce qu'il inclut.
- `Match` n'est pas évalué : ses réglages ne sont jamais appliqués.
- `#` à l'intérieur d'un mot coupe la valeur de `IdentityFile` ou `CertificateFile`. Mettez
  la valeur entre guillemets doubles.
- **Tout importer** coche une ligne **Doublon**, qui est ensuite ignorée.

## Différences avec le Heimdall C#

- `Motclé=valeur` est lu comme OpenSSH le lit.
- Tous les blocs `Host` à motif s'appliquent, pas seulement `Host *`.
- Un second bloc pour le même nom est fusionné ; le C# le laisse de côté.
- Une passerelle n'est réutilisée que si sa passerelle précédente est la même : un hôte
  atteint par deux chemins a deux passerelles. Deux nouvelles avec des fichiers de clé différents
  restent deux.
- Une redirection partagée par plusieurs hôtes est dite une fois, avec leur nombre.
- Un fichier qui dépasse les limites ci-dessus est refusé en entier.
- Un hôte dont la route ne peut pas être importée est listé non coché ; le C# le coche.
