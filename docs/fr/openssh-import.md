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
4. Cochez les hôtes voulus. Les nouveaux sont déjà cochés, sauf ceux dont la route ne peut
   pas être importée (voir plus bas). **Tout importer** coche les autres et ne touche pas à
   ceux-là.
5. Appuyez sur **Importer**.

Un hôte dont le nom est déjà celui d'un profil (majuscules ou minuscules) affiche
**Doublon**. Il n'est pas importé, même coché : le profil existant n'est pas modifié.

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

### `Include`

`Include` est suivi quand il est placé **avant la première ligne `Host` ou `Match`** d'un
fichier. Dans un bloc, il n'est pas suivi, et le diagnostic le dit.

| Refusé ou limité | Pourquoi |
|---|---|
| Un chemin réseau, ou un nom de périphérique sous Windows | L'ouvrir pourrait envoyer vos identifiants ailleurs. |
| Un lien (lien symbolique, jonction) | Il pourrait mener n'importe où. |
| Un chemin hors du dossier du fichier choisi et de votre dossier personnel | Seuls ceux-là sont de confiance. |
| Sous Linux, un fichier d'un autre utilisateur, ou modifiable par d'autres | OpenSSH le refuse aussi. |
| Plus de 4 niveaux, 32 fichiers, ou 2 Mio au total | Une limite. |

- Un chemin relatif part du dossier du fichier choisi.
- `*` ou `?` ne fonctionnent que dans le nom du fichier, pas dans un nom de dossier.
- Un fichier qui n'existe pas est ignoré, comme le fait OpenSSH. Un motif qui ne correspond
  à aucun fichier est signalé.

Les blocs `Match` ne sont pas lus, et le diagnostic le dit.

## Options : gardées, signalées, ignorées

| Option | Ce qui se passe |
|---|---|
| `HostName` | Gardé. `%h` (le nom) et `%%` sont remplacés. Toute autre substitution `%` : **l'hôte est laissé de côté**, et c'est dit. Sans `HostName`, le nom sert d'adresse, et c'est dit. |
| `Port` | Gardé. Une valeur hors de 1 à 65535 devient 22, et c'est dit. |
| `User` | Gardé. |
| `IdentityFile` | Le premier est gardé. Un `~` au début devient votre dossier personnel, et c'est dit. Les autres substitutions comme `%d` sont gardées telles quelles. |
| `CertificateFile` | Gardé pour le profil si c'est un chemin absolu sans substitution `%` (sauf `%%`). Sinon abandonné, et c'est dit. |
| `ProxyJump` | Devient une chaîne de passerelles SSH (voir plus bas). |
| `ProxyCommand` | Non importé, et c'est dit. |
| `LocalForward`, `DynamicForward`, `RemoteForward` | Voir plus bas. |
| `Match` | Non lu, et c'est dit. |
| Toute autre option (`ForwardAgent`, `Compression`, ...) | Ignorée, listée comme **Directive inconnue ignorée**. |

**Les mots de passe et les phrases de passe ne sont jamais importés.** Saisissez-les à la
première connexion.

Un chemin de clé ou de certificat **sur un partage réseau ou un périphérique est effacé**,
pour qu'un fichier ne puisse pas faire contacter un partage à cet ordinateur. Un fichier de
clé qui n'existe pas est gardé et compté comme avertissement dans le résumé.

## Serveurs de rebond (`ProxyJump`)

`ProxyJump [utilisateur@]hôte[:port]`, avec plusieurs hôtes séparés par des virgules,
devient une chaîne de passerelles SSH.

- Chaque serveur de rebond est lu comme un hôte : `HostName`, `Port`, `User` et
  `IdentityFile` viennent des sections qui correspondent à son nom. Un utilisateur ou un
  port écrit dans `ProxyJump` l'emporte.
- Le `CertificateFile` d'un serveur de rebond n'est **pas** importé. Indiquez-le sur la
  passerelle après l'import.
- Le `ProxyJump` du **premier** serveur de rebond est ouvert avant lui, comme le fait
  OpenSSH. Le `ProxyJump` d'un serveur suivant n'est pas lu.
- Une chaîne compte au plus **cinq** passerelles.
- Une passerelle existante est réutilisée quand l'hôte, le port, le compte et la passerelle
  précédente sont les mêmes. L'aperçu dit **réutilise la passerelle existante**. Ses
  réglages restent les siens.
- `ProxyJump none` signifie aucun rebond.

## Les routes qui ne peuvent pas être importées

La ligne affiche **Route non importée : connexion directe** à la place de la chaîne de
passerelles, et n'est **pas cochée**. L'hôte devait être atteint à travers un autre :
Heimdall ne choisit pas pour vous une connexion directe. **Tout importer** la laisse. Vous
pouvez la cocher à la main, puis ajouter une passerelle au profil.

Cela arrive quand l'hôte, ou son premier serveur de rebond, a :

- un `ProxyCommand` ;
- un `ProxyJump` avec un `ProxyCommand` dans le même bloc ;
- une substitution `%` dans `ProxyJump` ;
- un `ProxyJump` qui n'est pas de la forme `[utilisateur@]hôte[:port]` : guillemets,
  espaces ou adresse IPv6 ;
- une chaîne qui revient sur elle-même ;
- plus de cinq passerelles.

Si un serveur de rebond a un `HostName` avec une substitution que Heimdall ne peut pas
remplacer, l'hôte qui passe par lui est **absent** de la liste.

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
- Une adresse d'écoute de `LocalForward` qui est un autre nom d'hôte ou une autre adresse
  IP, ou qui est vide (`:8080`), est remplacée par l'adresse de bouclage, et c'est dit.
- Un `LocalForward` écrit avec `*` comme adresse d'écoute (`*:8080`) n'est **pas importé**.
- L'adresse d'écoute d'un `DynamicForward` est abandonnée, et c'est dit quand elle n'est pas
  de bouclage.
- L'adresse d'écoute d'un `RemoteForward` est abandonnée sans message.

**Une redirection dans `Host *` ou un bloc à motif** s'applique à beaucoup d'hôtes. Le
diagnostic le dit une fois, avec le nombre d'hôtes : chacune de leurs sessions ouvre cette
écoute.

## Limites d'un fichier

Un fichier qui dépasse l'une de ces limites ne donne **rien** : l'aperçu dit
**Trop d'hôtes, de motifs, de redirections ou de chaînes de rebond : rien de ce fichier
n'est importé**.

| Limite | Valeur |
|---|---|
| Lignes, fichiers inclus comptés | 100 000 |
| Longueur d'une ligne | 8 192 octets |
| Hôtes | 10 000 |
| Motifs sur les lignes `Host` | 20 000 |
| Longueur d'un nom ou d'un motif | 255 octets |
| Lignes `LocalForward` | 1 000 |
| Redirections `LocalForward` une fois données à chaque hôte | 100 000 |

Un fichier est aussi refusé quand la comparaison de chaque nom avec chaque motif serait trop
longue. Le fichier choisi doit être un fichier ordinaire d'au plus 2 Mio, lisible en texte
UTF-8.

## Différences avec le Heimdall C#

- `Motclé=valeur` est lu comme OpenSSH le lit.
- Tous les blocs `Host` à motif s'appliquent, pas seulement `Host *`.
- Un second bloc pour le même nom est fusionné ; le C# le laisse de côté.
- Une passerelle n'est réutilisée que si sa passerelle précédente est la même : un hôte
  atteint par deux chemins a deux passerelles.
- Une redirection partagée par plusieurs hôtes est dite une fois, avec leur nombre.
- Un fichier qui dépasse les limites ci-dessus est refusé en entier.
- Un hôte dont la route ne peut pas être importée est listé non coché ; le C# le coche.
