## 02 栈溢出

> 本章整理栈溢出的成因、常见利用方式和 ROP 基本思想，用于直接查阅，不再出现“练习/建议”等措辞。

---

### 2.0 栈溢出快速速查（做题用）

#### 2.0.1 解题通用流程（Checklist）

- **1. 看保护**
  - `checksec ./pwn`：
    - 关注：`Canary / NX / PIE / RELRO`。
- **2. 看漏洞点**
  - 是否有：`gets/strcpy/scanf("%s")/read(..., size太大)/数组越界` 等。
- **3. 算偏移 `offset_ret`**
  - 利用 cyclic/pattern 或直接在 gdb 里看，从缓冲区开头到返回地址的字节数。
- **4. 选利用思路**
  - 按 2.0.2 的「保护组合 → 利用套路」选方案。
- **5. 写 payload/ROP 链**
  - 统一用 `padding = b"A"*offset_ret`，后面接返回地址 / gadget / 参数。

#### 2.0.2 常见保护组合 → 利用套路

- **无 NX，无 Canary，无 ASLR，无 PIE**
  - 典型：练手题 / 古早题。
  - 套路：**栈 shellcode 注入**。
- **有 NX，无 Canary，无 PIE（ASLR 可关/弱）**
  - 套路一：**ret2text**，直接跳隐藏函数 `win()`。
  - 套路二：**ret2libc**，调用 `system("/bin/sh")`。
- **有 NX + ASLR，无 PIE**
  - 程序基址固定，libc/栈/堆随机。
  - 套路：先泄露 libc 地址 → 算基址 → ROP `system("/bin/sh")`。
- **有 NX + ASLR + PIE + Canary**
  - 最难的组合。
  - 套路：信息泄露 canary + 程序基址 + libc 基址 → 复杂 ROP。

#### 2.0.3 常用 payload 模板（64 位）

- **模板一：直接跳 `win()`（ret2text）**

```text
payload = padding
        + p64(win_addr)
```

- **模板二：ret2libc 调 `system("/bin/sh")`**

```text
payload = padding
        + p64(pop_rdi_ret)   # gadget
        + p64(binsh_addr)    # 第一参数 "/bin/sh"
        + p64(system_addr)   # 调用 system
```

- **模板三：补齐栈对齐用 ret（有时需要）**

```text
payload = padding
        + p64(ret)           # 用于对齐（例如 16 字节对齐）
        + p64(pop_rdi_ret)
        + p64(binsh_addr)
        + p64(system_addr)
```

> 下面是更详细的原理说明，做题时不够熟的时候再往下翻。

---

### 2.1 栈溢出成因与基本模型

#### 2.1.1 栈上的局部缓冲区与溢出

典型代码形态：

```c
void vuln() {
    char buf[0x100];          // 局部缓冲区，位于当前函数栈帧
    gets(buf);                // 不做长度检查
}
```

函数调用后，栈框架大致如下（高地址 → 低地址）：

```text
高地址
────────────────────────
  调用者栈帧更高部分
────────────────────────
  返回地址（ret addr）
────────────────────────
  旧 rbp
────────────────────────
  buf[0x100]              ← 从这里开始写入
────────────────────────
低地址
```

当输入长度 > `sizeof(buf)` 时，写入会越过 `buf`，继续覆盖：

- 其他局部变量（若存在）；
- 保存的 `rbp`；
- 返回地址。

只要可以控制溢出内容，就可以通过覆盖返回地址控制 `rip`，在 `ret` 时跳转到任意地址。

#### 2.1.2 典型危险函数和模式

容易导致栈溢出的几类用法：

- 明显不安全的库函数：
  - `gets`
  - `strcpy / strcat`
  - `sprintf(buf, "%s", user_input)`
  - `scanf("%s", buf)`
- 手写循环缺乏边界检查：
  - 边界写错：`for (i = 0; i <= 0x100; ++i) buf[i] = input[i];`
  - 下标完全可控：`buf[idx] = c; // idx 受用户控制且未检查`

抽象模型：

- 「栈上的数组/缓冲区」 + 「写入长度/下标未正确限制」 ⇒ 覆盖后续的栈数据（包含返回地址）。

#### 2.1.3 偏移（offset）的概念

实际利用时，需要知道：

- 从缓冲区开头到**返回地址所在栈位置**之间有多少字节，记为 `offset_ret`。

构造 payload 时一般的形式：

```text
[offset_ret 字节任意填充]
[新的返回地址（8 字节）]
[可选的后续数据，例如 ROP 链参数等]
```

当函数执行 `ret` 时：

- CPU 从栈顶弹出「新的返回地址」，加载到 `rip`，从而实现跳转。

### 2.2 无保护 / 保护较弱时的利用

- **完全无保护（关 ASLR+NX+Canary+PIE）**
  - 在栈上直接写入 shellcode
  - 把返回地址改到栈上 shellcode 的位置（或者跳到 `.bss` 等可写可执行段）
- **只开部分保护时**
  - 例如：关 NX，只开 canary：思考怎么泄露 canary

### 2.3 ret2text / ret2libc 基础

- **ret2text**
  - 直接把返回地址改为程序中现有函数（如 `system` 包装函数）或某个 gadget
  - 适用场景：有现成想用的函数且地址已知/可算
- **ret2libc**
  - 泄露某个 libc 函数真实地址（例如 `puts@got`）
  - 通过偏移算出 libc 基址
  - 构造 `system("/bin/sh")` 链：
    - 找 `system` 地址
    - 找 `"/bin/sh"` 字符串地址（libc 内或自己写入）
- **关键点**
  - 调用约定：如何在 ROP 链里“伪造函数调用”的参数

### 2.4 基本 ROP 思想

- **什么是 ROP**
  - Return-Oriented Programming：利用二进制中现有的短小指令片段（gadget）
- **常用 gadget**
  - `pop rdi ; ret`
  - `pop rsi ; pop r15 ; ret` 等
- **典型使用方式**
  - 布置栈上的“返回地址链”，每次 `ret` 跳到下一个 gadget/函数
- **工具**
  - `ROPgadget`, `ROPGgadget`, `one_gadget` 等

### 2.5 实战练习建议

- **最小 demo**
  - 写一个简单溢出程序，关闭各种保护，完成：
    - 找偏移 → 覆盖返回地址 → 跳到一个你自己写的 `win()` 函数
- **进阶**
  - 开 NX，保留其他关闭：
    - 用 ret2libc 拿 shell
  - 开 ASLR：
    - 想办法泄露地址，再利用

### 2.6 你可以在这里补充的内容

- 每道栈溢出题目建议整理：
  - 题目保护情况（`checksec` 输出）
  - 漏洞点分析（源码/反汇编截图）
  - 利用步骤（找偏移 → 泄露 → 计算基址 → 构造 ROP）
  - 完整 `exp.py`（推荐统一使用 `pwntools` 模板）
- 总结一份「常用 ROP 模板」，便于后面直接套用。

