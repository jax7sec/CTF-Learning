## 04 堆利用

> 目标：理解 glibc 堆分配的大致原理，掌握几种经典堆利用手法。

### 4.1 基础概念

- **堆与栈的区别**
  - 堆：动态分配，`malloc/free` 管理
  - 栈：函数调用自动分配/回收
- **glibc ptmalloc 基本结构**
  - chunk 头部字段：`prev_size, size, fd, bk` 等
  - in-use / free chunk 的区别
  - 各种 bin：fastbin、smallbin、largebin、unsorted bin，大致用途

### 4.2 常见堆漏洞类型

- **Use-After-Free (UAF)**
  - 内存块被释放后仍然使用
- **Double Free**
  - 同一指针被 `free` 两次
- **堆溢出**
  - 写越界导致破坏相邻 chunk 的头部或数据
- **Uninitialized / Overlap**
  - 未初始化的堆块 / 堆块重叠利用

### 4.3 fastbin 利用（以 glibc 2.23 为典型）

- **fastbin 特点**
  - 单向链表，按大小分多个 bin
  - 无合并操作，容易被伪造指针欺骗
- **fastbin dup / double free**
  - 通过 double free 控制 fastbin 链表
  - 伪造下一次 `malloc` 返回的地址（例如逼近到 `__malloc_hook` 附近）

### 4.4 unsorted bin / smallbin / largebin 利用

- **unsorted bin attack**
  - 利用 `bk/fd` 写任意地址（旧版本）
- **smallbin / largebin attack**
  - 通过修改链表指针，在 consolidate / 插入时制造任意写
- **注意版本差异**
  - 不同 glibc 版本对这些攻击的保护不同，需根据版本查资料

### 4.5 现代常见利用目标

- **hook 覆盖**
  - `__malloc_hook`, `__free_hook` 改写为 `system` 或一段 ROP gadget
- **函数指针/虚表指针**
  - 堆上对象里的函数指针、虚函数表指针被覆盖
- **全局数据结构**
  - 覆盖全局链表 / 数组中的指针

### 4.6 分析堆题的一般流程

- **1. 理解菜单与操作**
  - 增/删/改/查对应 `malloc/free`/写入/打印 的组合
- **2. 用调试器观察堆**
  - `pwndbg`: `heap`, `vis`, `bins`, `arena` 等命令
- **3. 找到可控点**
  - 能否 UAF？能否 double free？写入是否有越界？
- **4. 设计利用链**
  - 构造出“任意地址读/写” → 选择一个合适的利用目标（hook/ GOT / 函数指针等）

### 4.7 你可以在这里补充的内容

- 针对不同 glibc 版本（如 2.23 / 2.27 / 2.31）整理差异与可用技巧
- 为每种利用方式（fastbin dup, unsorted bin attack, tcache attack 等）：
  - 写一个最小 demo（自己编的小程序）
  - 写一篇「从零到一」的说明和 exp

