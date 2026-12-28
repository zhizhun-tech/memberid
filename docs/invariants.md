# MemberID 核心不变量 / MemberID core invariants

## INV-001

### 组织成员身份相互独立

每个成员（Member）只属于一个组织，拥有独立的身份。同一个人在不同组织中的成员身份彼此独立。仅凭手机号、邮箱、显示名或外部身份相同，不得关联或合并成员账户，也不得在账户之间转移权限。

**反例**　同一个人在甲、乙两个组织使用同一手机号。系统仅凭这一点，就让乙组织的账户继承了甲组织账户的管理员权限。

### Member identities are independent across organizations

Each Member belongs to exactly one organization and has an independent identity. A person who belongs to multiple organizations has a distinct Member identity in each. Matching phone numbers, email addresses, display names or external identities alone must never link or merge Member accounts or transfer authority between them.

**Counterexample** A person uses the same phone number in organizations A and B. On that basis alone, the system grants their account in B the administrator privileges they hold in A.

## INV-002

### 身份标识具有永久性

永久身份标识一经分配，在该身份存续期间必须保持稳定，且永远不得分配给其他身份。对于以成员为主体的 OIDC 账户，同一签发者下的不同成员必须具有不同的 `sub`。修改资料或更换认证方式不得改变成员的 `(iss, sub)`。

**反例**　删除一个成员后，使用相同用户名创建新成员。签发者把原成员的 `sub` 分配给了新成员，导致下游应用把两者识别为同一账户。

### Permanent identifiers stay with one identity

Once assigned, a permanent identifier must remain stable for the lifetime of that identity and must never be reassigned to another identity. For OIDC accounts with a Member as the subject, distinct Members under the same issuer must have distinct `sub` values. Changes to a Member's profile or authentication methods must preserve their `(iss, sub)` pair.

**Counterexample** After a Member is deleted, a new Member is created with the same username. The issuer assigns the former Member's `sub` to the new Member, causing a downstream application to treat them as the same account.

## INV-003

### 失效与撤销不得超出应有范围

当某项条件不再成立或执行撤销操作时，影响范围仅限于直接涉及的对象和依赖该对象或条件的访问。其他仍满足全部条件的独立访问必须保持有效。

**反例**　甲、乙两个成员账户在同一浏览器中各自登录。用户仅选择退出甲账户，系统却同时结束了乙账户仍然有效的独立会话。

### Invalidation and revocation must stay within scope

When a condition ceases to hold or a revocation takes effect, only the direct targets and access that depends on those targets or that condition may be affected. Independent access that still meets all its requirements must remain valid.

**Counterexample** Members A and B sign in separately through the same browser. The user chooses to sign out of A alone, but the system also ends B's independent, still-valid session.

## INV-004

### 管理员权限不因操作对象是自己而改变

在授权范围内，管理员对自己的 Member 和同等条件下的其他 Member 享有相同的管理权限。唯一例外是管理员不得直接撤销自己的管理员身份。

**反例**　两名管理员满足相同的条件。系统允许其中一人更改另一人的在职管理来源，却仅因操作对象是本人而拒绝其更改自己的在职管理来源。

### Administrators have the same permissions over their own Member

Within their authorized scope, administrators have the same management permissions over their own Member as over other Members under equivalent conditions. The sole exception is that administrators must never directly revoke their own administrator assignment.

**Counterexample** Two administrators meet the same conditions. The system lets one change the other's lifecycle authority but denies the same change to the administrator's own Member solely because the actor and target are the same.
