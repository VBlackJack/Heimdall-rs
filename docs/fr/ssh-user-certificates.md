[English version](../ssh-user-certificates.md)

# Certificats utilisateur SSH

Heimdall peut se connecter à un serveur SSH avec un certificat utilisateur OpenSSH : une clé
publique signée par une autorité de certification (CA), à laquelle le serveur fait confiance
au lieu de lister votre clé. Cette page dit où Heimdall trouve le certificat, ce qu'il en fait
et ce qui vous est signalé.

## D'où vient le certificat

Pour chaque maillon d'une connexion (le serveur lui-même, et chaque passerelle sur le chemin),
Heimdall prend le premier de ces éléments qui existe :

1. **Le fichier de certificat nommé sur le profil ou la passerelle.** Le formulaire de profil
   a un champ **Certificat SSH** ; une passerelle a un champ **Chemin du certificat**. Les
   passerelles ont leur propre champ : le certificat d'un profil n'est jamais utilisé pour sa
   passerelle.
2. **`<clé>-cert.pub` à côté du fichier de clé**, là où OpenSSH le cherche (`id_ed25519` →
   `id_ed25519-cert.pub`).
3. **Un certificat qu'un agent SSH détient pour la clé** (Pageant, l'agent OpenSSH de Windows
   et autres).

Quand le profil ne nomme aucun fichier de clé, aucun fichier de certificat n'est lu. Les
certificats qu'un agent SSH détient sont tout de même proposés, dans la même limite que les
autres clés de l'agent (3).

Un chemin de certificat sans fichier de clé est ignoré : un certificat s'utilise toujours avec
sa clé. Le formulaire le dit sous le champ.

## Comment il est proposé

- Le certificat est essayé **une seule fois**, avant la clé simple. Si le serveur le refuse,
  Heimdall continue avec la clé simple et les autres méthodes de connexion.
- Un certificat nommé sur le profil remplace le fichier à côté de la clé. Si le certificat
  nommé ne peut pas être proposé (voir plus bas), un certificat que l'agent détient pour la
  clé est tout de même essayé.
- Heimdall ne propose pas un certificat qu'aucun serveur n'accepterait :
  - un certificat **expiré** ;
  - un certificat **pas encore valide** ;
  - un certificat émis pour **une autre clé** que celle du profil (pour un fichier à côté de
    la clé ou venant de l'agent ; un fichier nommé est différent, voir plus bas) ;
  - un **certificat d'hôte**, que les serveurs n'acceptent pas pour connecter un utilisateur.

  La clé simple est alors utilisée, et les avis ci-dessous disent pourquoi.
- **Le serveur décide.** Les principals qu'un certificat doit nommer et la CA de confiance
  relèvent de la configuration du serveur (`TrustedUserCAKeys`, `AuthorizedPrincipalsFile`).
  Heimdall ne les vérifie pas : il vous signale seulement, après un refus, que le compte ne
  figure pas parmi les principals du certificat.

## Un fichier nommé inutilisable arrête la connexion

Une faute de frappe dans un chemin ne doit pas retomber en silence sur la clé simple. Quand un
fichier de certificat est nommé sur le profil (ou une passerelle) et que le profil a un
fichier de clé, la connexion s'arrête avant toute connexion réseau si le fichier :

- n'est pas un chemin absolu (un chemin relatif est refusé) ;
- n'existe pas ;
- n'est pas un fichier ordinaire (un dossier, par exemple) ;
- ne peut pas être lu ;
- dépasse 64 Kio ;
- n'est pas un certificat OpenSSH ;
- est un certificat émis pour une autre clé que le fichier de clé du profil.

L'erreur nomme le fichier et la raison. Pour une clé dont la partie publique n'est connue
qu'une fois déchiffrée, la dernière vérification a lieu après la saisie de la phrase secrète,
toujours avant que le certificat soit proposé.

Un certificat que le serveur refuse, ou expiré, ou pas encore valide, n'est pas une erreur de
ce genre : la clé simple est essayée.

## Ce que vous voyez

- **Dans le formulaire.** Sous le champ de clé du formulaire de profil et de la boîte de
  dialogue de passerelle, une pastille montre ce que Heimdall a trouvé : valide jusqu'à une
  date (ou sans expiration), expire dans N jours, expiré, pas encore valide, pour une autre
  clé, un certificat d'hôte, ou un problème avec le fichier nommé. Rien n'est lu pour une clé
  ou un certificat situé sur un partage réseau ou un chemin de périphérique.
- **Après la connexion.** Un avis dans la barre d'état quand le certificat est sur le point
  d'expirer (7 jours ou moins restants, un jour entamé compte), ou quand il n'a pas été proposé
  parce qu'il est expiré, pas encore valide, pour une autre clé ou un certificat d'hôte. Le
  constat d'une passerelle est précédé du nom de la passerelle.
- **Après un refus de connexion.** Les mêmes constats sont ajoutés au texte de l'erreur, et
  quand un certificat a été proposé alors qu'aucun de ses principals n'est le compte, le texte
  dit que le serveur peut le refuser pour cette raison.
- **Certificats de courte durée.** Un certificat dont toute la fenêtre de validité fait 7
  jours ou moins (ceux qu'une CA SSH émet pour une session ou une heure) est toujours sur le
  point d'expirer : il n'est donc jamais signalé comme tel. Il est signalé une fois expiré.

## Profils importés

- Les données du Heimdall C# et les lignes `CertificateFile` d'OpenSSH sont importées avec le
  chemin du certificat. Un `CertificateFile` d'OpenSSH n'est conservé que s'il est un chemin
  absolu une fois `~` remplacé et sans jeton `%` (`%%` excepté) ; sinon il est abandonné et
  l'import le signale.
- Comme la clé, un chemin de certificat **sur un partage réseau ou un périphérique est
  effacé** à l'import d'un fichier que vous avez choisi, pour qu'un fichier ne puisse pas
  pousser cet ordinateur vers un partage.
- Les **sessions partagées** (sources partagées MobaXterm) ne portent jamais de chemin de
  certificat.

## Limites

- **Client SSH intégré seulement.** Un profil ouvert dans PuTTY (mode externe) transmet le
  fichier de clé et pas le certificat, comme la version C#.
- Un fichier de certificat peut faire jusqu'à **64 Kio**.
- Le serveur décide de la CA de confiance et des principals acceptés.
