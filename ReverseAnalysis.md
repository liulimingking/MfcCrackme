# MFCApplication3 逆向分析报告

## 基本信息

| 项目 | 内容 |
|------|------|
| 文件名称 | MFCApplication3.exe |
| 文件路径 | `D:\Projects\CppProjects\MFCApplication3\x64\Release\MFCApplication3.exe` |
| 架构 | x64 |
| 基址 | `0x140000000` |
| 文件类型 | PE32+ (64-bit) |
| 开发框架 | Microsoft Foundation Classes (MFC) |
| 分析日期 | 2026-04-17 |

---

## 程序概述

这是一个基于 MFC 框架开发的 Windows 对话框应用程序，实现了一个简单的密码验证功能（CrackMe）。程序包含一个密码输入框和一个验证按钮，用户输入密码后点击按钮进行验证。

### 程序功能
- 显示密码输入界面
- 接收用户输入的密码
- 验证密码是否正确
- 显示验证结果（成功/失败）

---

## 关键字符串分析

通过 IDA 字符串分析，发现以下关键字符串：

| 字符串 | 用途 | 地址 |
|--------|------|------|
| `"opensesame"` | 硬编码的正确密码 | 代码中内联 |
| `"Access Granted."` | 密码正确提示 | `0x140003760` |
| `"Access Denied."` | 密码错误提示 | `0x14000376E` |
| `"Password:"` | 密码标签文本 | `0x14000339F` |
| `"Check Password"` | 按钮文本 | `0x140003412` |

---

## 核心函数分析

### 1. 应用程序入口 - `CMFCApplication3App::InitInstance`

**地址**: `0x1400023B0`  
**大小**: `0x1BC` (444 字节)

#### 功能描述
应用程序的初始化入口点，负责创建主对话框并启动消息循环。

#### 伪代码
```cpp
__int64 __fastcall CMFCApplication3App::InitInstance(CMFCApplication3App *this)
{
    // 初始化通用控件
    InitCtrls.dwSize = 8;
    InitCtrls.dwICC = 255;
    InitCommonControlsEx(&InitCtrls);
    
    // MFC 初始化
    CWinApp::InitInstance(this);
    AfxEnableControlContainer(0);
    
    // 创建 Shell 管理器
    CShellManager *v2 = new CShellManager();
    
    // 设置视觉管理器
    CMFCVisualManager::SetDefaultManager(&CMFCVisualManagerWindows::classCMFCVisualManagerWindows);
    
    // 设置注册表键
    CWinApp::SetRegistryKey(this, &szRegistryKey);
    
    // 创建并显示主对话框
    CMFCApplication3Dlg dlg;
    CDialogEx::CDialogEx(&dlg, 0x66u, 0);  // 对话框 ID: 0x66 (102)
    
    // 初始化对话框成员
    dlg.m_hIcon = LoadIconW(ModuleState->m_hCurrentResourceHandle, (LPCWSTR)0x80);
    this->m_pMainWnd = &dlg;
    
    // 运行模态对话框
    CDialog::DoModal(&dlg);
    
    // 清理资源
    ControlBarCleanUp();
    return 0;
}
```

#### 关键点
- 对话框资源 ID: `0x66` (102) - `IDD_MFCAPPLICATION3_DIALOG`
- 图标资源 ID: `0x80` (128) - `IDR_MAINFRAME`
- 使用模态对话框 (`DoModal`) 运行程序

---

### 2. 对话框初始化 - `CMFCApplication3Dlg::OnInitDialog`

**地址**: `0x140003220`  
**大小**: `0x224` (548 字节)

#### 功能描述
初始化对话框界面，创建密码标签、输入框和验证按钮。

#### 伪代码
```cpp
__int64 __fastcall CMFCApplication3Dlg::OnInitDialog(CMFCApplication3Dlg *this)
{
    // 调用父类初始化
    CDialog::OnInitDialog(this);
    
    // 获取系统菜单
    HMENU SystemMenu = GetSystemMenu(this->m_hWnd, 0);
    CMenu *v3 = CMenu::FromHandle(SystemMenu);
    
    // 添加"关于"菜单项 (ID: 0x10)
    if (v3) {
        AppendMenuW(v3->m_hMenu, 0x800u, 0, 0);  // 分隔符
        AppendMenuW(v3->m_hMenu, 0, 0x10u, strAboutMenu);  // 关于菜单
    }
    
    // 设置窗口图标
    SendMessageW(this->m_hWnd, 0x80u, 1u, (LPARAM)this->m_hIcon);  // 大图标
    SendMessageW(this->m_hWnd, 0x80u, 0, (LPARAM)this->m_hIcon);   // 小图标
    
    // 创建密码标签 (CStatic)
    CRect labelRect(10, 20, 150, 46);
    CStatic* pLabel = new CStatic();
    pLabel->Create(L"Password:", WS_CHILD | WS_VISIBLE | SS_LEFT, labelRect, this, 0xFFFF);
    
    // 创建密码输入框 (CEdit)
    CRect editRect(120, 18, 320, 46);
    CEdit::Create(&this->m_editPwd, 0x50800000u, &editRect, this, 0x3E9u);  // ID: 1001
    
    // 创建验证按钮 (CButton)
    CRect btnRect(10, 60, 150, 96);
    this->m_btnRun.Create(L"Check Password", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 
                          btnRect, this, 1000u);  // ID: 1000
    
    return 1;
}
```

#### 控件信息

| 控件 | 类型 | ID | 位置 (x, y, w, h) |
|------|------|-----|-------------------|
| Password 标签 | CStatic | `0xFFFF` | (10, 20, 140, 26) |
| 密码输入框 | CEdit | `1001` (`0x3E9`) | (120, 18, 200, 28) |
| 验证按钮 | CButton | `1000` (`0x3E8`) | (10, 60, 140, 36) |

---

### 3. 密码验证核心 - `CMFCApplication3Dlg::OnRunCrackMe` ⭐

**地址**: `0x140003670`  
**大小**: `0x17F` (383 字节)

#### 功能描述
**这是程序的核心验证函数**，当用户点击"Check Password"按钮时触发。函数获取用户输入的密码并与硬编码的密码进行比较。

#### 伪代码
```cpp
void __fastcall CMFCApplication3Dlg::OnRunCrackMe(CMFCApplication3Dlg *this)
{
    ATL::CStringT<wchar_t, StrTraitMFC<wchar_t, ATL::ChTraitsCRT<wchar_t>>> s;
    ATL::CStringT<wchar_t, StrTraitMFC<wchar_t, ATL::ChTraitsCRT<wchar_t>>> secret;
    
    // 获取用户输入的密码
    s.m_pszData = 0;
    CWnd::GetWindowTextW(&this->m_editPwd, &s);
    
    // 初始化密码字符串
    secret.m_pszData = m_pszData;
    
    // 设置硬编码密码 "opensesame"
    if ((unsigned __int64)L"opensesame" >= 0x10000) {
        ATL::CSimpleStringT<wchar_t, 0>::SetString(&secret, L"opensesame", 10);
    } else {
        // 从资源加载（此处不会执行）
        StringResourceHandle = AfxFindStringResourceHandle((unsigned __int16)L"opensesame");
        ATL::CStringT<wchar_t, StrTraitMFC<wchar_t, ATL::ChTraitsCRT<wchar_t>>>::LoadStringW(
            &secret, StringResourceHandle, (unsigned __int16)L"opensesame");
    }
    
    // 字符串比较（逐字符比较）
    do {
        v7 = *(unsigned __int16 *)((char *)m_pszData_1 + (char *)m_pszData - (char *)s.m_pszData);
        v8 = *m_pszData_1 - v7;
        if (v8)
            break;
        ++m_pszData_1;
    } while (v7);
    
    // 根据比较结果显示消息框
    if (v8) {
        // 密码错误
        n16 = 16;  // MB_ICONERROR
        Access_Denied = L"Access Denied.";
    } else {
        // 密码正确
        n16 = 64;  // MB_ICONINFORMATION
        Access_Denied = L"Access Granted.";
    }
    
    AfxMessageBox(Access_Denied, n16, 0);
    
    // 释放字符串资源
    // ... 引用计数管理代码
}
```

#### 关键发现

| 项目 | 值 |
|------|-----|
| **硬编码密码** | `"opensesame"` |
| **密码长度** | 10 个字符 |
| **字符串编码** | Unicode (UTF-16) |
| **比较方式** | 逐字符比较 |
| **成功图标** | `MB_ICONINFORMATION` (64) |
| **失败图标** | `MB_ICONERROR` (16) |

#### 调用关系
- **被调用位置**: 消息映射表中的按钮点击事件 (ID: 1000)
- **调用地址**: `0x1402227A8` (消息映射表入口)

---

### 4. 绘图处理 - `CMFCApplication3Dlg::OnPaint`

**地址**: `0x140003520`  
**大小**: `0x138` (312 字节)

#### 功能描述
处理窗口绘制消息，当窗口最小化时绘制应用程序图标。

#### 伪代码
```cpp
void __fastcall CMFCApplication3Dlg::OnPaint(CMFCApplication3Dlg *this)
{
    if (IsIconic(this->m_hWnd)) {
        // 窗口最小化时绘制图标
        CPaintDC dc;
        CPaintDC::CPaintDC(&dc, this);
        
        // 擦除背景
        SendMessageW(this->m_hWnd, 0x27u, (WPARAM)dc.m_hDC, 0);
        
        // 获取图标尺寸
        int cxIcon = GetSystemMetrics(11);  // SM_CXICON
        int cyIcon = GetSystemMetrics(12);  // SM_CYICON
        
        // 获取客户区矩形
        CRect rect;
        GetClientRect(this->m_hWnd, &rect);
        
        // 居中绘制图标
        DrawIcon(dc.m_hDC, 
                 (rect.Width() - cxIcon + 1) / 2,
                 (rect.Height() - cyIcon + 1) / 2,
                 this->m_hIcon);
        
        CPaintDC::~CPaintDC(&dc);
    } else {
        // 正常状态下调用父类绘制
        CDialog::OnPaint(this);
    }
}
```

---

## 程序结构图

```
MFCApplication3.exe
├── CMFCApplication3App (应用程序类)
│   └── InitInstance() @ 0x1400023B0
│       └── 创建 CMFCApplication3Dlg
│
└── CMFCApplication3Dlg (对话框类)
    ├── OnInitDialog() @ 0x140003220
    │   ├── 创建 "Password:" 标签
    │   ├── 创建密码输入框 (ID: 1001)
    │   └── 创建 "Check Password" 按钮 (ID: 1000)
    │
    ├── OnRunCrackMe() @ 0x140003670 ⭐ [关键函数]
    │   ├── 获取输入框文本
    │   ├── 与 "opensesame" 比较
    │   └── 显示验证结果
    │
    ├── OnPaint() @ 0x140003520
    └── OnSysCommand() @ 0x140003450
```

---

## 破解方案

### 方案 1: 直接获取密码
**密码**: `opensesame`

直接输入正确密码即可通过验证。

### 方案 2: 修改条件跳转（推荐）

在 `OnRunCrackMe` 函数中，找到字符串比较后的条件跳转指令：

```asm
; 伪代码位置: 0x140003759 附近
; 根据 v8 的值决定跳转

; 原始逻辑:
; if (v8) -> 显示 "Access Denied."
; else   -> 显示 "Access Granted."
```

**Patch 方法**:
1. 找到比较后的条件跳转指令（通常是 `JNZ` 或 `JZ`）
2. 修改为无条件跳转 `JMP`，或反转条件
3. 这样无论输入什么密码都会显示 "Access Granted."

### 方案 3: 修改硬编码密码

在地址 `0x140003722` 附近，找到字符串 `"opensesame"` 的引用，修改为其他字符串。

### 方案 4: 修改消息框参数

直接修改 `AfxMessageBox` 调用的参数，将错误消息改为成功消息。

---

## 导入函数分析

程序使用了以下关键 Windows API：

### MFC 相关函数
| 函数 | 模块 | 用途 |
|------|------|------|
| `AfxMessageBox` | MFC | 显示消息框 |
| `CWnd::GetWindowTextW` | MFC | 获取窗口文本 |
| `CDialog::DoModal` | MFC | 运行模态对话框 |
| `CWinApp::InitInstance` | MFC | 应用程序初始化 |

### Windows API
| 函数 | 模块 | 用途 |
|------|------|------|
| `LoadIconW` | USER32 | 加载图标 |
| `SendMessageW` | USER32 | 发送窗口消息 |
| `GetSystemMenu` | USER32 | 获取系统菜单 |
| `AppendMenuW` | USER32 | 添加菜单项 |
| `GetClientRect` | USER32 | 获取客户区矩形 |
| `DrawIcon` | USER32 | 绘制图标 |
| `IsIconic` | USER32 | 检查窗口是否最小化 |

---

## 安全分析

### 弱点
1. **硬编码密码**: 密码 `"opensesame"` 直接硬编码在代码中
2. **明文比较**: 使用明文字符串比较，没有哈希处理
3. **无混淆**: 代码逻辑清晰，易于分析

### 改进建议
1. 使用密码哈希（如 SHA-256）存储验证值
2. 添加代码混淆或加壳保护
3. 使用动态密码或网络验证
4. 添加反调试技术

---

## 附录

### A. 资源 ID 定义

| 名称 | ID (十六进制) | ID (十进制) |
|------|---------------|-------------|
| IDD_MFCAPPLICATION3_DIALOG | `0x66` | 102 |
| IDR_MAINFRAME | `0x80` | 128 |
| IDC_EDIT_PASSWORD | `0x3E9` | 1001 |
| IDC_BUTTON_CHECK | `0x3E8` | 1000 |
| IDM_ABOUTBOX | `0x10` | 16 |

### B. 消息映射表

按钮点击事件 (ID: 1000) 映射到 `OnRunCrackMe` 函数：
- 消息映射表地址: `0x1402227A8`
- 处理函数地址: `0x140003670`

### C. 分析工具

- **IDA Pro**: 反汇编和反编译
- **IDA MCP Server**: 自动化分析接口
- **Hex-Rays**: 伪代码生成

---

## 总结

这是一个入门级别的 MFC CrackMe 程序，适合逆向工程初学者练习。程序结构清晰，使用了标准的 MFC 框架，核心验证逻辑简单直接。通过 IDA 分析可以快速定位关键函数和硬编码密码。

**分析完成时间**: 2026-04-17  
**分析师**: IDA MCP + AI Assistant
