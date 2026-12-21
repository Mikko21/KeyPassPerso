# KeyPassPerso

Gestionnaire de mots de passe personnel, zero-knowledge, déployable sur Vercel.

## Sécurité

- Chiffrement **AES-256-GCM** dans le navigateur (WebCrypto, aucune lib crypto tierce).
- Clé dérivée du mot de passe maître via **PBKDF2-SHA256, 600 000 itérations**, sel aléatoire, puis HKDF en deux sous-clés :
  `encKey` (chiffrement, non extractible) et `authKey` (authentification auprès de l'API).
- **2FA obligatoire (TOTP)** : ouvrir le coffre exige le mot de passe maître **et** un code à 6 chiffres
  (ou un des 10 codes de secours à usage unique). Anti-rejeu, verrouillage 15 min après 5 codes faux.
- Le secret TOTP est stocké scellé sous une clé dérivée de `authKey` : une fuite du store Blob seule ne le révèle pas.
- Sessions : 12 h par onglet, ou 30 jours si « faire confiance à cet appareil ». Révocables à tout moment
  (« Déconnecter tous les appareils » révoque aussi tous les accès agents) ; un changement de mot de passe maître
  invalide toutes les sessions des autres appareils.
- Le serveur ne voit jamais le mot de passe maître ni le coffre en clair : il stocke le blob chiffré + `sha256(authKey)`.
  **Exception assumée : les entrées partagées avec un agent.** Pendant un appel MCP, le serveur déchiffre ces identifiants
  (avec le jeton de l'agent) pour se connecter à ta place ; ils restent en mémoire le temps de l'appel et, chiffrés sous le jeton,
  dans la session de navigation (30 min).
- Le client refuse tout paramètre KDF plus faible que PBKDF2 600 000 itérations (le serveur aussi) : un serveur compromis
  ne peut pas forcer une dérivation au rabais pour brute-forcer ton mot de passe.
- Sans session 2FA valide, l'API répond la même chose que le mot de passe soit bon ou faux : pas d'oracle pour deviner
  le mot de passe maître sans le second facteur.
- Stockage : **Vercel Blob privé**, écriture atomique par ETag, **historique des 30 dernières versions**,
  supprimé à chaque changement de mot de passe maître (il était chiffré avec l'ancien).
- Verrouillage auto après inactivité, presse-papiers effacé automatiquement, clés uniquement en mémoire.
- CSP stricte (`default-src 'none'`, aucun script/style tiers, polices auto-hébergées), HSTS, `frame-ancestors 'none'`, `noindex`.
- **Pas de récupération possible** si tu perds le mot de passe maître. La sauvegarde exportée s'ouvre avec le mot de passe seul
  (pas de 2FA) : garde-la hors ligne.

## Fonctionnalités

Entrées par catégories (identifiants, banque, crypto, Wi‑Fi, notes sécurisées…), favoris, recherche (`Ctrl/⌘+K`),
générateur de mots de passe (CSPRNG sans biais), jauge de robustesse, codes 2FA TOTP des sites intégrés,
historique et restauration de versions, export/import de sauvegarde chiffrée, changement de mot de passe maître,
gestion 2FA (nouvelle application, nouveaux codes de secours, déconnexion de tous les appareils), verrouillage `Ctrl/⌘+Maj+L`.

## Accès agents (routines IA)

Permet à une routine IA (tâche planifiée claude.ai, agent…) de se connecter à certains sites avec tes identifiants
**sans jamais les recevoir**.

- Dans l'app : Réglages → Accès agents → Nouvel accès. Tu choisis les entrées, l'expiration ; l'app génère une clé `kpa_…`
  (affichée une fois) et rechiffre uniquement ces entrées sous une clé dérivée de ce jeton. Le serveur ne stocke que
  `sha256(jeton)` et le chiffré.
- Dans claude.ai : connecteur personnalisé, URL `https://<ton-domaine>/api/mcp`, en-tête `Authorization: Bearer kpa_…`.
- Outils MCP : `list_logins`, `site_login`, `site_get`, `site_submit`. La connexion, les cookies et le mot de passe restent
  côté serveur ; l'agent reçoit le texte, les formulaires et les liens des pages.
- **Lecture seule par défaut** : `site_submit` n'existe pas pour l'agent tant que tu n'autorises pas l'envoi de formulaires,
  et alors seulement vers une liste de chemins (ex. `/reservations.php`). Les champs mot de passe, e-mail, 2FA et paiement
  sont toujours refusés : une page piégée ne peut pas faire changer l'e-mail ou le mot de passe du compte.
- **Page de connexion figée** : l'agent ne choisit pas où le mot de passe est envoyé. Formulaire en POST uniquement, vers
  le même hôte ; domaine exact (+ `www.`), sous-domaines seulement si tu les autorises.
- Mot de passe masqué s'il réapparaît, y compris encodé (URL, HTML, JSON, base64).
- Le contenu des pages est remis entre marqueurs « contenu non fiable », sans le texte caché (CSS, `hidden`, `aria-hidden`,
  caractères invisibles), pour limiter l'injection de prompt.
- Journal en ajout seul (un événement par fichier) : outil, URL sans query string, méthode, champs envoyés.
- https uniquement, sessions de 30 min, expiration obligatoire (90 jours max), révocation immédiate ; retirer une entrée
  d'un accès ferme ses sessions ouvertes.
- Fonctionne avec les sites à formulaires classiques (ex. Active-Court / CK Sportcenter). Les connexions purement JavaScript,
  CAPTCHA ou SMS ne sont pas prises en charge.

Guide pas à pas : [docs/GUIDE-ACCES-IA.md](docs/GUIDE-ACCES-IA.md).

## Développement

```bash
npm install
npm run dev        # UI seule ; l'API /api nécessite `vercel dev` (store Blob lié)
npm test           # crypto, TOTP (vecteurs RFC 6238), merge, API
npm run build
```

## Déploiement sur Vercel

1. Importe le repo dans Vercel (framework détecté : Vite).
2. Projet → **Storage** → Create → **Blob**, accès **Private**, région Paris (`cdg1`) → Connect au projet
   (`BLOB_STORE_ID` est injecté, auth OIDC).
3. Settings → Environment Variables : `KPP_SETUP_TOKEN` (ex. `openssl rand -base64 32`), puis redéploie.
4. Ouvre le site : mot de passe maître + jeton → scan du QR code 2FA → sauvegarde des codes de secours.
5. Autres appareils : même URL → mot de passe maître → code 2FA.
6. **Obligatoire** : Firewall → *Rate limit* sur `/api/vault` et `/api/mcp`, 30 requêtes / 60 s / IP → Deny.
   Le limiteur intégré vit en mémoire de chaque instance : il ne suffit pas seul.

## Format du coffre

```json
{ "format": "keypassperso", "v": 1, "kdf": { "name": "PBKDF2-SHA256", "iterations": 600000, "salt": "…" },
  "iv": "…", "ct": "…", "rev": 3, "updatedAt": 1761680000000 }
```
