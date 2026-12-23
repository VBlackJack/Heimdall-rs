[English version](../host-certificates.md)

# Certificats d'hôte et règles de confiance

Un certificat d'hôte est la clé publique d'un serveur signée par une autorité de
certification (CA). Il dit à quels noms de serveur la clé appartient et pour combien de temps.
Heimdall accepte un tel serveur sans vous interroger quand vous lui avez dit de faire
confiance à cette autorité pour ce serveur.

Cette page concerne les serveurs SSH. Le certificat avec lequel vous vous connectez est autre
chose : voir [Certificats utilisateur SSH](ssh-user-certificates.md).

## Quand un certificat est accepté

Heimdall ne demande un certificat à un serveur que si une règle nomme une autorité pour lui.
Le certificat est accepté, sans question, quand tout ceci est vrai :

- il est signé par une autorité nommée pour ce serveur et ce port, et cette clé n'est pas
  révoquée pour lui ;
- c'est un certificat d'hôte, sans option critique ;
- l'autorité l'a signé avec Ed25519, ECDSA, une clé de sécurité, ou RSA avec SHA-256 ou
  SHA-512 (jamais `ssh-rsa`, qui est du SHA-1) ;
- l'un de ses principaux nomme le serveur tel que le profil l'écrit ;
- il est valide maintenant.

Un certificat accepté l'emporte sur la clé enregistrée pour ce serveur, et sa clé n'est pas
ajoutée à votre liste. Quand Heimdall a déjà des clés enregistrées pour le serveur, il ne
demande que des certificats de ces types de clé.

Une clé ou une autorité révoquée est refusée avant tout autre examen :
"La clé d'hôte de { $target } est révoquée : la connexion a été refusée. Clé :
{ $fingerprint }."

## Quand un certificat n'est pas approuvé

Heimdall juge alors la clé propre du serveur, celle que contient le certificat, comme si elle
avait été envoyée seule. Une clé déjà approuvée vous laisse entrer sans question, et la raison
n'est écrite que dans le journal. Sinon la question sur la clé, ou l'erreur de clé changée,
se termine par "Certificat d'hôte non approuvé : ...".

| Raison affichée | Que faire |
| --- | --- |
| une autorité est nommée pour ce serveur, mais il a présenté une clé et non un certificat | Demandez à l'administrateur si ce serveur est réglé pour présenter son certificat. |
| son certificat n'est pas signé par une autorité nommée pour ce serveur | Vérifiez l'autorité et les noms de serveur de votre règle. Demandez à l'administrateur quelle autorité signe ce serveur. |
| son certificat n'est pas un certificat d'hôte | Le serveur a reçu un certificat utilisateur. L'administrateur doit émettre un certificat d'hôte. |
| son certificat porte des options critiques | L'administrateur doit l'émettre de nouveau sans elles. |
| son certificat est signé avec un algorithme faible ou inconnu | L'administrateur doit le signer de nouveau avec Ed25519, ECDSA ou RSA avec SHA-2. |
| la signature de son certificat ne se vérifie pas | N'acceptez pas la clé sur cette base. Prévenez l'administrateur. |
| son certificat n'est pas encore valide | Vérifiez l'horloge de votre ordinateur, puis prévenez l'administrateur. |
| son certificat a expiré | Vérifiez l'horloge de votre ordinateur, puis demandez un certificat renouvelé. |
| son certificat ne nomme aucun principal | L'administrateur doit l'émettre avec les noms du serveur. |
| son certificat ne nomme pas ce serveur | Connectez-vous avec un nom que le certificat liste, ou demandez un certificat avec le nom que vous utilisez. |
| la clé que porte son certificat est d'un type qui n'a pas été proposé | Heimdall n'a demandé que les types de clé qu'il a enregistrés. Retirez l'ancienne clé de ce serveur des clés d'hôtes approuvées, ou demandez un certificat de ce type. |

Avant d'accepter une clé à la question, comparez son empreinte avec celle que votre
administrateur vous a donnée.

## Faire confiance à une autorité

Votre administrateur vous donne un fichier `known_hosts` avec une ligne commençant par
`@cert-authority`, et l'empreinte de cette clé.

1. Ouvrez le bouton **Autres actions** au-dessus de l'arbre des sessions, puis **Importer des
   hôtes SSH de confiance...**. Le bouton **Importer known_hosts** de la page des clés
   approuvées fait la même chose.
2. Choisissez le fichier.
3. Sous **Règles de confiance du fichier**, lisez l'autorité : les serveurs qu'elle couvre,
   son type de clé et son empreinte.
4. **Comparez l'empreinte** avec celle que votre administrateur vous a donnée.
5. Cochez l'autorité.
6. Cliquez sur **Importer et approuver 1 autorité** (le bouton dit le nombre d'autorités cochées).

- **Aucune autorité n'est cochée** à l'ouverture de la fenêtre. Les clés révoquées le sont.
- Chaque nouvelle autorité porte un avertissement : Heimdall acceptera tout serveur
  correspondant à ces noms que la clé a signé, même si la clé propre du serveur a changé.
- Un motif fait uniquement de jokers, comme `*`, est signalé d'abord : "Ceci couvre tous les
  serveurs auxquels vous vous connectez. Le détenteur de cette clé peut se faire passer pour
  n'importe lequel d'entre eux."
- Tant qu'une autorité est cochée, **la touche Entrée ne fait rien**. Seul le bouton importe.

| Ce que dit la fenêtre | Sens |
| --- | --- |
| Déjà dans vos règles | Rien à ajouter. |
| Révoquée : ne peut pas être approuvée | Le fichier ou vos règles révoquent cette clé, pour un serveur quelconque. |
| Le type de clé ... n'est pas pris en charge : elle ne servirait jamais | DSA ou un type que Heimdall ne connaît pas. |
| Cette clé RSA fait moins de 1024 bits : elle ne servirait jamais | Une autorité dont la clé est trop petite. |

La ligne d'une clé DSA, ou d'un type que Heimdall ne connaît pas, n'est jamais proposée
comme clé à approuver : elle est listée avec "Type de clé non pris en charge".

Si l'écriture des clés échoue en cours de route, la fenêtre dit combien ont été enregistrées
avant l'échec. Elles restent, de même que les règles de confiance déjà ajoutées.

Une ligne illisible est comptée et signalée : une ligne `@cert-authority` n'est pas proposée,
et ce qu'une ligne `@revoked` non lue révoque n'est pas refusé.

Une clé révoquée par le fichier ou par vos règles, **pour un serveur quelconque**, est
affichée **Révoquée**, "Cette clé est révoquée : non importée", pour tout autre serveur aussi. C'est
plus strict qu'OpenSSH, qui révoque une clé pour les serveurs que sa ligne nomme. À la
connexion, une révocation s'applique aux serveurs qu'elle nomme.

## Les clés révoquées de votre fichier OpenSSH

À chaque démarrage, quoi que dise le réglage **Importer le fichier known_hosts d'OpenSSH au
démarrage**, Heimdall copie les lignes `@revoked` de `~/.ssh/known_hosts` dans ses règles de
confiance.

- Seulement les lignes `@revoked`. Une ligne `@cert-authority` n'est **jamais** approuvée
  ainsi.
- Une ligne déjà dans les règles n'est pas écrite une seconde fois.
- Une ligne d'un type de clé que Heimdall n'utilise jamais est laissée de côté.
- Un fichier absent : rien à copier.

Toute connexion SSH, y compris par une passerelle SSH, attend la fin de cette copie, pour
qu'aucune révocation ne soit manquée. Après trois secondes, la carte de connexion affiche
"Lecture de ~/.ssh/known_hosts en cours. Les connexions SSH démarrent dès qu'elle est
terminée." D'ici là, rien ne peut être importé, pas même une simple
clé, et aucune règle de confiance ne peut être supprimée.

À la fin, Heimdall dit ce qui s'est mal passé, le cas échéant :

| Message | Que faire |
| --- | --- |
| ... lignes @revoked de ... n'ont pas pu être lues et ne sont pas appliquées ... | Corrigez les lignes nommées (les cinq premières le sont). Ce qu'elles révoquent n'est pas refusé d'ici là. |
| ... existe mais ne peut pas être lu ... | Vérifiez le fichier : droits, que c'est bien un fichier, sa taille (50 Mio au plus) et son encodage. |
| Le dossier personnel est inconnu : ~/.ssh/known_hosts n'a pas été lu à ce démarrage ... | Heimdall n'a pas trouvé votre dossier personnel et n'a donc pas cherché le fichier : une révocation ajoutée depuis sa dernière lecture n'est pas refusée. Vérifiez que votre compte a son profil utilisateur (Windows) ou son dossier personnel (Linux), puis redémarrez Heimdall. |
| Les révocations de votre known_hosts OpenSSH sont respectées durant cette session, mais n'ont pas pu être enregistrées | Vérifiez que le fichier des règles et son dossier sont accessibles en écriture. |
| Les révocations de votre known_hosts OpenSSH n'ont pas pu être appliquées ... | Redémarrez Heimdall. Tant que cela échoue, ne comptez pas sur ces révocations. |
| Le fichier des règles de confiance est inutilisable : aucune connexion SSH n'est établie tant qu'il n'est pas réparé | Voir [Réparer le fichier](#réparer-le-fichier). |

**Une révocation que vous avez supprimée revient** au démarrage suivant si sa ligne est encore
dans `~/.ssh/known_hosts`. Supprimez-la là aussi.

## La page des clés approuvées

Elle est dans les réglages : onglet **SSH**, **Clés d'hôtes**. Sous les clés d'hôtes
approuvées, la carte **Autorités de certification et clés révoquées** liste vos règles : les
serveurs, le type de clé et l'empreinte.

- Toutes les autorités sont listées. Au plus 100 clés révoquées le sont ; le reste est compté.
- La recherche des clés d'hôtes approuvées filtre aussi les clés révoquées, par serveur ou
  empreinte. Elle ne filtre pas les autorités.
- Un nom de serveur haché est affiché "un serveur, dont le nom est masqué dans le fichier".
- Une autorité dont la clé est aussi révoquée le dit.
- La page dit aussi quand `~/.ssh/known_hosts` nomme des autorités que vous n'avez pas
  importées.

**Copier l'empreinte** copie l'empreinte entière. **Supprimer** demande confirmation, et la
réponse par défaut est **Annuler**.

| Vous supprimez | Ce qui change |
| --- | --- |
| Une autorité | Heimdall vérifie de nouveau la clé propre de chaque serveur et vous interroge pour ceux qu'il ne connaît pas. Les sessions ouvertes le restent. Une autre règle peut encore approuver la même autorité : la question le dit. |
| Une clé révoquée | Un serveur qui l'utilise peut de nouveau être approuvé, sans question si sa clé figure encore dans votre liste. Une autorité qui a la même clé est de nouveau approuvée. |

## Le fichier `known_hosts.policy`

Les règles sont dans un fichier à part, à côté du `known_hosts` de Heimdall, et non dans votre
`~/.ssh` :

- Windows : `%APPDATA%\Heimdall-rs\config\known_hosts.policy`
- Linux : `~/.config/heimdall-rs/known_hosts.policy`, ou `heimdall-rs/known_hosts.policy` sous
  `$XDG_CONFIG_HOME` si vous le définissez
- avec `--data-dir` : `config\known_hosts.policy` sous ce dossier

Une règle par ligne : un marqueur, les motifs de serveur, puis une clé ou une empreinte
SHA-256.

```text
# Serveurs du laboratoire, signés par notre CA
@cert-authority *.lab.example,!old.lab.example ssh-ed25519 AAAA...
@revoked db.lab.example,[web.lab.example]:2222 SHA256:...
```

- Les motifs sont ceux d'OpenSSH : `*`, `?`, `!` pour exclure, `[nom]:port` pour un port autre
  que 22. Ils sont séparés par des virgules, sans espace.
- Les lignes vides et les lignes commençant par `#` sont conservées.
- Une règle d'un type de clé jamais utilisé est conservée et ignorée.

### L'éditer à la main

1. Fermez Heimdall. Tant qu'il tourne, il écrit ce fichier, et il garde en mémoire les
   révocations lues dans `~/.ssh/known_hosts`.
2. Modifiez le fichier et enregistrez-le en texte UTF-8.
3. Démarrez Heimdall.

Heimdall ajoute les nouvelles règles à la fin et ne retire que les lignes de la règle que vous
supprimez. Tout le reste, commentaires et espacements compris, reste identique à l'octet près.

### Réparer le fichier

Si le fichier ne peut pas être lu, n'est pas en UTF-8, ou contient **une** ligne qui n'est pas
une règle correcte, **toute connexion SSH est refusée** : sans règles, chaque révocation
tomberait. Une ligne `known_hosts` ordinaire, sans `@cert-authority` ni `@revoked`, n'est pas
une règle correcte.

Sur une connexion refusée, le message commence par "Le fichier des règles de confiance est
inutilisable". Il nomme le fichier, et la ligne quand l'une n'est pas valide, puis dit que
faire :

> Le fichier des règles de confiance est inutilisable : ...`known_hosts.policy`: line 3 of
> the trust rules is not valid. Si une ligne n'est pas valide, corrigez-la. Écarter le
> fichier retire aussi toutes les autorités et toutes les clés révoquées qu'il contient.

La fenêtre d'import ("Rien n'a été importé : ...") et le message au démarrage donnent le
même conseil. La page des clés approuvées ne le montre que tant que le fichier est
inutilisable : un fichier réparé est lu aussitôt.

1. Corrigez la ligne nommée, ou vérifiez les droits du fichier.
2. Si ce n'est pas possible, déplacez le fichier ailleurs.

Le déplacer fait perdre **toutes les autorités et toutes les révocations**. Les révocations de
`~/.ssh/known_hosts` sont copiées de nouveau au démarrage suivant. Les autorités sont à
importer de nouveau, et les révocations venues d'ailleurs sont à ajouter de nouveau.

## Limites

- Vous ne pouvez pas ajouter une règle à la main dans l'interface : importez un fichier, ou
  éditez `known_hosts.policy`.
- Au démarrage, seul `~/.ssh/known_hosts` est lu : ni `known_hosts2`, ni les fichiers du
  système.
- Un fichier choisi qui contient plus de 10 000 règles de confiance n'en propose aucune.
- La fenêtre d'import liste au plus 100 nouvelles clés révoquées, et au plus 100 qui ne
  serviraient jamais ; le reste est compté. Les nouvelles comptées sont importées aussi.
