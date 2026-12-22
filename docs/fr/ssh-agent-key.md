[English version](../ssh-agent-key.md)

# Une clé d'agent SSH par session

Un agent SSH (l'agent OpenSSH de Windows, Pageant et autres) peut détenir beaucoup de clés.
Vous pouvez limiter une session, ou une passerelle, à **une seule** d'entre elles. Heimdall
propose alors cette clé de l'agent, et aucune autre.

## Pourquoi

- Un serveur compte chaque clé refusée dans sa limite (`MaxAuthTries`). Avec plusieurs clés,
  il peut fermer la connexion pour trop d'échecs avant que la bonne soit proposée.
- Sans choix, et sans fichier de clé, Heimdall ne propose que les trois premières clés des
  agents (une quatrième quand la première clé de sécurité vient plus loin). Une clé plus
  basse dans la liste n'est jamais proposée. Une clé choisie est proposée où qu'elle soit.

## Comment choisir

**Pour une session** (profil SSH ou SFTP) :

1. Ouvrez le formulaire du profil.
2. Dans les identifiants SSH, repérez **Clé d'agent**.
3. Prenez une clé. Chaque entrée montre le début de son empreinte (`SHA256:...`, comme
   l'affiche `ssh-add -l`), son type, puis son commentaire. Une fois une clé choisie, son
   empreinte et son commentaire entiers sont affichés sous la liste.
4. Enregistrez.

**Pour une passerelle :** ouvrez la boîte de dialogue de la passerelle et choisissez une clé
dans **Clé d'agent SSH**.

- Le formulaire dit : "C'est la seule clé d'agent proposée au serveur. Si elle n'est pas
  chargée dans l'agent, la connexion est refusée."
- **N'importe quelle clé (par défaut)** retire la limite.
- **Actualiser** interroge de nouveau les agents, par exemple après le chargement d'une clé.
- Un certificat détenu par un agent est listé comme la clé qu'il certifie. Une clé détenue
  deux fois, ou par deux agents, est listée une fois.
- Une clé choisie qu'aucun agent ne détient en ce moment reste dans la liste, sous son
  empreinte abrégée, avec **Non chargée actuellement** sous la liste. Elle reste choisie.
- Les agents interrogés suivent le réglage **Préférence d'agent SSH**.

## Chaque saut a son propre choix

Le choix d'un profil ne sert que pour son serveur. Chaque passerelle du chemin a le sien, fait
dans la boîte de dialogue de la passerelle. Le choix d'une passerelle vaut pour tout ce qui
passe par elle : les sessions SSH, mais aussi les sessions RDP, les tunnels et les outils qui
l'empruntent.

Dans la boîte de dialogue de la passerelle, le test de route utilise la clé qui y est choisie,
même avant l'enregistrement.

## Les onglets ouverts gardent la limite

- Si vous supprimez une session alors que son onglet est ouvert, l'onglet n'utilise toujours
  que la clé enregistrée en dernier pour cette session quand il se reconnecte, tant que
  Heimdall tourne.
- **Se connecter avec un autre protocole...**, en choisissant SSH, garde la clé choisie de
  la session. Enregistrer un tel onglet comme profil la garde aussi.

## L'ordre de connexion

Avec une clé choisie, Heimdall essaie, dans cet ordre :

1. **Le fichier de clé**, si le profil ou la passerelle en a un, avec son certificat s'il y en
   a un.
2. **La clé d'agent choisie** : d'abord son certificat, quand un agent en détient un, puis la
   clé. Elle n'est pas reproposée quand le fichier de clé est cette même clé.
3. **Les autres méthodes** que le serveur autorise (keyboard-interactive, mot de passe).

**Un fichier de clé est toujours essayé en premier.** Si le serveur l'accepte, la clé choisie
ne sert pas et rien n'est dit. Pour vous connecter avec la seule clé d'agent, laissez le
fichier de clé vide.

Certains serveurs demandent un premier facteur et n'acceptent les clés qu'ensuite. La clé
choisie est alors proposée après ce premier facteur, et avant un mot de passe.

Aucune autre clé de l'agent n'est proposée.

## Quand la clé choisie n'est pas chargée

La connexion est **refusée avant de contacter un serveur**, même avec un fichier de clé.
Le message nomme l'empreinte :

> La clé d'agent SSH SHA256:... n'est chargée dans aucun agent. Cette session n'utilise que
> cette clé : aucune autre clé d'agent n'a été essayée. Chargez-la dans l'agent, ou
> choisissez une autre clé dans les paramètres de la session ou de la passerelle, puis
> reconnectez-vous.

Pour une passerelle, le message commence par **Sur une passerelle du chemin :**.

**Pour réparer :** chargez la clé dans l'agent (`ssh-add`, ou ajout dans Pageant), ou
choisissez une autre clé, puis reconnectez-vous. Heimdall ne réessaie pas de lui-même.

Une clé que l'agent ne détient qu'à travers un certificat expiré, sans la clé elle-même, donne
le même message.

## Quand la clé est refusée

Si le serveur refuse la clé choisie, si l'agent ne signe pas avec elle, ou si le serveur
n'accepte pas les clés, ou cesse de les accepter avant que la clé choisie soit proposée,
Heimdall continue avec les autres méthodes de l'étape 3.

- Si aucune ne réussit, la connexion échoue.
- Si l'une réussit, un onglet de terminal SSH ou un onglet Fichiers (SFTP) vous le dit dans la
  barre d'état : **Connexion ouverte sans la clé d'agent SSH choisie**, et pourquoi : "le
  serveur l'a refusée", "l'agent n'a pas signé avec elle" ou "ce serveur n'accepte pas les
  clés". Pour une passerelle, le message commence par **Sur la passerelle** et son nom.
- Il n'y a pas d'avis pour une passerelle utilisée par un tunnel, une session RDP, une
  session WinRM ou un programme externe.

## Transfert d'agent

Choisir une clé ne limite **pas** le transfert d'agent. Quand le transfert est activé, l'hôte
distant peut toujours utiliser toutes les clés de l'agent. Le formulaire du profil le dit en
rouge, sous la liste et dans l'onglet **Options**.

## PuTTY

Un profil avec une clé choisie n'est **pas ouvert dans PuTTY** (mode externe) : Heimdall ne
peut pas garantir que PuTTY ne propose que cette clé. Ouvrez-le dans un onglet, ou retirez le
choix. Cela concerne le choix propre du profil, pas celui d'une passerelle.

## Outils externes

Un programme que vous avez configuré comme outil externe démarre tel que configuré : la
limite ne s'applique pas à lui.

## Copies et imports

- **Dupliquer** une session copie son choix.
- Le choix est conservé sur cet ordinateur. Un export au format C# ne l'emporte pas.
- **Aucun import n'apporte de choix**, pas même la clé choisie dans le Heimdall C# :
  choisissez-la de nouveau.
- Importer de nouveau les données du Heimdall C# **efface** le choix des profils mis à jour.
  Importer de nouveau un fichier MobaXterm le conserve.
- Quand un import écrit par-dessus une session limitée, par exemple avec **Remplacer**, et
  que la limite disparaît, le rapport le dit : "1 session n'est plus limitée à une seule clé
  d'agent." (avec le nombre de sessions).
