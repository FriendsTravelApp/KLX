# BikriBazar Firestore Security Specification (Phase 0 TDD)

## 1. Data Invariants
1. **Settings (`settings/site`)**: Only verified Admins (`isAdmin()`) may create, update, or delete site branding, footer links, and contact details. Anyone may read `settings/site`.
2. **Public Catalog (`categories`, `banners`, `promoAds`)**: Publicly readable by all visitors (including unauthenticated Incognito users). Only verified Admins (`isAdmin()`) may create, update, or delete catalog documents.
3. **Listings (`posts/{postId}`)**:
   - Visitors and unauthenticated users may only read (`get` / `list`) documents where `status == 'approved'`.
   - Non-admin users must be signed in with a verified email (`request.auth.token.email_verified == true`), can only create posts with `ownerId == request.auth.uid` and `status == 'pending'`, and cannot self-approve or overwrite another user's post.
   - `ownerId` and `createdAt` are immutable after creation; `createdAt` and `updatedAt` must equal `request.time`.
   - Document IDs must match `^[a-zA-Z0-9_-]+$` and stay `<= 128` characters.
4. **Community Reviews (`reviews/{reviewId}`)**:
   - Visitors may only read reviews with `status == 'approved'`.
   - Signed-in verified users may submit reviews only with `ownerId == request.auth.uid`, `status == 'pending'`, and empty `adminReply == ''`.
   - Only verified Admins (`isAdmin()`) may approve reviews or write `adminReply`.
5. **Admin Roster (`admins/{uid}`)**: Only readable by the matching UID or an existing Admin; only writable by an existing Admin.

## 2. The "Dirty Dozen" Adversarial Payloads
1. **Unauthenticated Settings Tamper**: Anonymous user attempts `setDoc(doc(db, 'settings', 'site'), { brandName: 'Hacked' })` -> **DENIED**.
2. **Unauthenticated Banner Injection**: Anonymous user attempts `setDoc(doc(db, 'banners', 'banner-1'), ...)` -> **DENIED**.
3. **Self-Approved Post Bypass**: Regular signed-in user attempts to create a post with `status: 'approved'` -> **DENIED**.
4. **Identity Spoofing on Post Create**: Regular signed-in user attempts to create a post with `ownerId: 'someone-else'` -> **DENIED**.
5. **Shadow Field Injection**: User includes an undocumented field `isFeaturedSuper: true` on `posts` or `reviews` -> **DENIED** via `keys().hasOnly(...)`.
6. **Admin Escalation via Review Reply**: Regular user creates or updates a review setting `adminReply: 'Official Verified'` -> **DENIED**.
7. **Post Status Escalation on Update**: Post owner tries to update their pending post's `status` from `'pending'` to `'approved'` -> **DENIED**.
8. **Immutable Field Tampering**: User tries to change `ownerId` or `createdAt` during an update -> **DENIED**.
9. **Spoofed Timestamp Attack**: User passes a backdated `createdAt: new Date(2020, 0, 1)` instead of `serverTimestamp()` -> **DENIED** via `== request.time`.
10. **ID Poisoning**: Client attempts to create `/posts/../../admins/evil` or a 500-char ID -> **DENIED** via `isValidId()`.
11. **Unverified Email Spoof**: User with `email: 'vivibazar23@gmail.com'` and `email_verified: false` attempts admin write -> **DENIED**.
12. **Pending Post Scraping**: Unauthenticated visitor queries `collection(db, 'posts')` without `where('status', '==', 'approved')` -> **DENIED** via `allow list` checking `resource.data.status == 'approved'`.
