# 栈跟踪分析GDB脚本
# ====================
#
# 用于深度分析调用栈、检测栈相关漏洞和异常
# 使用方法: source stack_trace.gdb

# 设置基本参数
set pagination off
set width 0
set height 0
set print pretty on

# 定义增强型栈跟踪宏
define stack_trace_enhanced
    echo ===== 增强栈跟踪分析 =====\n

    printf "生成详细调用栈...\n\n"

    # 显示详细的栈回溯
    printf "=== 详细栈回溯 ===\n"
    bt full

    printf "\n=== 栈帧信息 ===\n"
    info frame

    printf "\n=== 寄存器状态 ===\n"
    info registers

    printf "\n=== 当前指令 ===\n"
    x/10i $pc

    echo ========================\n
end

# 定义栈帧遍历宏
define traverse_stack_frames
    echo ===== 栈帧遍历分析 =====\n

    set $frame_num = 0

    # 保存当前帧
    set $original_frame = $fp

    printf "遍历所有栈帧...\n\n"

    # 遍历每个栈帧
    while $frame_num < 50
        printf "=== 帧 %d ===\n", $frame_num

        # 切换到指定帧
        frame $frame_num

        # 显示帧信息
        printf "函数: "
        info frame

        # 显示局部变量
        printf "\n局部变量:\n"
        info locals

        # 显示参数
        printf "\n函数参数:\n"
        info args

        # 显示汇编代码
        printf "\n当前位置汇编:\n"
        x/5i $pc

        printf "\n"

        # 尝试移动到下一帧
        set $frame_num = $frame_num + 1

        # 检查是否还有更多帧
        if $frame_num >= 50
            printf "达到最大帧数限制\n"
            loop_break
        end
    end

    # 恢复原始帧
    frame 0

    echo =====================\n
end

# 定义栈溢出检测宏
define detect_stack_overflow
    echo ===== 栈溢出检测 =====\n

    printf "检测栈溢出模式...\n\n"

    # 1. 检查栈指针异常
    printf "1. 栈指针检查:\n"
    printf "   当前 RSP: %p\n", $rsp
    printf "   当前 RBP: %p\n", $rbp

    # 检查栈指针是否在合理范围内
    info proc mappings

    # 2. 检查返回地址
    printf "\n2. 返回地址检查:\n"
    printf "   当前帧返回地址: %p\n", *(void**)($rbp + 8)

    # 显示返回地址处的内容
    printf "   返回地址内容: "
    x/4xg ($rbp + 8)

    # 3. 检查栈内容异常模式
    printf "\n3. 栈内容模式检查:\n"
    printf "   检查溢出特征模式...\n"

    # 检查常见的溢出模式 (0x41414141, 0x42424242等)
    set $stack_start = $rsp
    set $i = 0

    while $i < 100
        set $value = *(long*)($stack_start + $i * 8)
        if $value == 0x4141414141414141
            printf "   发现溢出模式 AAAA @ %p\n", ($stack_start + $i * 8)
        end
        if $value == 0x4242424242424242
            printf "   发现溢出模式 BBBB @ %p\n", ($stack_start + $i * 8)
        end
        set $i = $i + 1
    end

    # 4. 检查栈金丝雀 (Stack Canary)
    printf "\n4. 栈保护检查:\n"
    # 这需要根据具体的编译选项来检查
    printf "   检查栈金丝雀状态...\n"

    echo ==================\n
end

# 定义ROP链检测宏
define detect_rop_chain
    echo ===== ROP链检测 =====\n

    printf "检测可能的ROP链...\n\n"

    # 分析栈上的返回地址
    printf "分析栈上返回地址模式:\n"

    set $stack_ptr = $rsp
    set $frame_count = 0

    # 遍历栈查找返回地址模式
    while $frame_count < 20
        set $potential_ret = *(void**)$stack_ptr

        printf "  帧 %d: 返回地址 %p", $frame_count, $potential_ret

        # 检查返回地址是否指向可执行区域
        # 这里简化处理，实际需要检查内存映射

        # 检查返回地址附近的指令
        printf " -> "
        x/1i $potential_ret

        set $stack_ptr = $stack_ptr + 8
        set $frame_count = $frame_count + 1
    end

    # 检查gadget模式
    printf "\n检查gadget模式:\n"
    printf "  寻找常见ROP gadgets...\n"

    echo ==================\n
end

# 定义栈信息收集宏
define collect_stack_info
    echo ===== 栈信息收集 =====\n

    printf "收集详细栈信息...\n\n"

    # 1. 基本栈信息
    printf "1. 基本栈信息:\n"
    printf "   栈顶 (RSP): %p\n", $rsp
    printf "   栈底 (RBP): %p\n", $rbp
    printf "   栈大小估算: %d bytes\n", ($rbp - $rsp)

    # 2. 栈内容dump
    printf "\n2. 栈内容 (前64字节):\n"
    x/64xb $rsp

    printf "\n3. 栈内容 (64位字):\n"
    x/32xg $rsp

    # 4. 查找栈上的字符串
    printf "\n4. 栈上字符串:\n"
    set $search_ptr = $rsp
    set $i = 0

    while $i < 100
        set $byte_val = *(unsigned char*)$search_ptr
        if $byte_val >= 32 && $byte_val <= 126
            printf "   可能的字符串 @ %p: ", $search_ptr
            x/s $search_ptr
        end
        set $search_ptr = $search_ptr + 8
        set $i = $i + 1
    end

    # 5. 查找栈上的指针
    printf "\n5. 栈上指针:\n"
    set $ptr_search = $rsp
    set $j = 0

    while $j < 50
        set $ptr_val = *(void**)$ptr_search
        # 简单检查是否像一个有效指针 (地址在合理范围内)
        if $ptr_val > 0x400000 && $ptr_val < 0x7fffffffffff
            printf "   潜在指针 @ %p -> %p\n", $ptr_search, $ptr_val
        end
        set $ptr_search = $ptr_search + 8
        set $j = $j + 1
    end

    echo ==================\n
end

# 定义崩溃点分析宏
define analyze_crash_point
    echo ===== 崩溃点分析 =====\n

    printf "分析程序崩溃点...\n\n"

    # 1. 崩溃位置信息
    printf "1. 崩溃位置:\n"
    printf "   指令指针 (RIP): %p\n", $rip
    printf "   崩溃指令: "
    x/1i $rip

    # 2. 崩溃上下文
    printf "\n2. 崩溃上下文:\n"
    printf "   前5条指令:\n"
    x/5i ($rip - 20)
    printf "   当前指令:\n"
    x/1i $rip
    printf "   后5条指令:\n"
    x/5i ($rip + 1)

    # 3. 关键寄存器
    printf "\n3. 关键寄存器:\n"
    printf "   RAX: %p\n", $rax
    printf "   RBX: %p\n", $rbx
    printf "   RCX: %p\n", $rcx
    printf "   RDX: %p\n", $rdx
    printf "   RSI: %p\n", $rsi
    printf "   RDI: %p\n", $rdi

    # 4. 内存访问分析
    printf "\n4. 内存访问分析:\n"
    printf "   检查崩溃原因...\n"

    # 尝试识别崩溃类型
    set $crash_addr = $rdi  # 通常第一个参数是崩溃地址
    if $crash_addr == 0
        printf "   崩溃类型: NULL指针解引用\n"
    else
        if $crash_addr < 0x1000
            printf "   崩溃类型: 近NULL指针解引用 (地址: %p)\n", $crash_addr
        else
            printf "   崩溃类型: 非法内存访问 (地址: %p)\n", $crash_addr
        end
    end

    echo ==================\n
end

# 定义完整栈分析流程
define analyze_stack_full
    echo \n
    echo ========================================
    echo           完整栈跟踪分析
    echo ========================================
    echo \n

    stack_trace_enhanced
    traverse_stack_frames
    detect_stack_overflow
    detect_rop_chain
    collect_stack_info
    analyze_crash_point

    echo \n
    echo ======== 栈分析完成 ========
    echo \n
end

# 定义栈比较宏 (用于比较不同时间点的栈状态)
define stack_compare_save
    echo ===== 保存栈状态 =====\n

    # 保存当前栈状态到文件
    set logging file stack_state.txt
    set logging on
    printf "=== 栈状态快照 ===\n"
    printf "时间戳: %d\n", time()
    printf "RSP: %p\n", $rsp
    printf "RBP: %p\n", $rbp
    x/100xg $rsp
    set logging off

    printf "栈状态已保存到 stack_state.txt\n"

    echo ==================\n
end

# 打印可用命令
define stack_help
    echo \n
    echo ===== 栈跟踪分析命令帮助 =====
    echo \n
    echo "可用命令:"
    echo "  stack_trace_enhanced      - 增强栈跟踪"
    echo "  traverse_stack_frames     - 遍历栈帧"
    echo "  detect_stack_overflow     - 检测栈溢出"
    echo "  detect_rop_chain         - 检测ROP链"
    echo "  collect_stack_info       - 收集栈信息"
    echo "  analyze_crash_point      - 分析崩溃点"
    echo "  analyze_stack_full       - 完整栈分析"
    echo "  stack_compare_save       - 保存栈状态"
    echo "  stack_help               - 显示此帮助"
    echo \n
    echo "使用示例:"
    echo "  (gdb) stack_trace_enhanced"
    echo "  (gdb) detect_stack_overflow"
    echo "  (gdb) analyze_stack_full"
    echo \n
    echo ============================
    echo \n
end

# 启动时显示帮助
printf "\n📚 栈跟踪分析脚本已加载\n"
printf "输入 'stack_help' 查看可用命令\n\n"
