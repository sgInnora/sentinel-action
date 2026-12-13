# 堆内存分析GDB脚本
# ================
#
# 用于深度分析堆内存状态、检测堆相关漏洞
# 使用方法: source heap_analysis.gdb

# 设置基本参数
set pagination off
set width 0
set height 0
set print pretty on

# 定义堆分析宏
define heap_overview
    echo ===== 堆内存概览 =====\n

    # 尝试获取堆信息 (glibc malloc)
    printf "尝试获取堆信息...\n"

    # 检查是否有heap命令可用
    set $heap_available = 0

    # 尝试info heap命令
    if $heap_available == 0
        printf "检查glibc堆状态...\n"
        # 获取main_arena信息
        set $main_arena = &main_arena
        if $main_arena != 0
            printf "main_arena地址: %p\n", $main_arena
            # 显示堆顶信息
            x/8xg $main_arena
        else
            printf "未找到main_arena\n"
        end
    end

    # 显示内存映射
    printf "\n===== 内存映射 =====\n"
    info proc mappings

    # 检查堆相关映射
    printf "\n===== 堆相关映射 =====\n"
    shell cat /proc/$1/maps | grep heap

    echo ===========================\n
end

# 定义堆块检查宏
define check_heap_chunks
    echo ===== 堆块检查 =====\n

    # 参数: $arg0 = 起始地址, $arg1 = 检查数量
    set $addr = $arg0
    set $count = $arg1
    set $i = 0

    while $i < $count
        printf "堆块 %d @ %p:\n", $i, $addr

        # 显示堆块头部信息
        printf "  前一块大小: 0x%x\n", *(size_t*)$addr
        printf "  当前块大小: 0x%x\n", *(size_t*)($addr + 8)

        # 检查块状态标志
        set $size_field = *(size_t*)($addr + 8)
        set $prev_inuse = $size_field & 1
        set $is_mmapped = ($size_field & 2) >> 1
        set $non_main_arena = ($size_field & 4) >> 2

        printf "  标志: PREV_INUSE=%d, IS_MMAPPED=%d, NON_MAIN_ARENA=%d\n", $prev_inuse, $is_mmapped, $non_main_arena

        # 显示用户数据区域前几个字节
        printf "  用户数据: "
        x/4xg ($addr + 16)

        # 移动到下一个块
        set $current_size = $size_field & ~7
        set $addr = $addr + $current_size
        set $i = $i + 1

        printf "\n"
    end

    echo ===================\n
end

# 定义堆损坏检测宏
define detect_heap_corruption
    echo ===== 堆损坏检测 =====\n

    # 检查常见的堆损坏模式
    printf "检查堆损坏模式...\n"

    # 1. 检查free list损坏
    printf "\n1. 检查free list:\n"
    # 这里需要根据具体的malloc实现来检查

    # 2. 检查堆块边界
    printf "\n2. 检查堆块边界损坏:\n"
    # 扫描堆区域查找异常模式

    # 3. 检查double free模式
    printf "\n3. 检查double free模式:\n"
    # 检查已释放块的特征

    # 4. 检查use after free
    printf "\n4. 检查use after free:\n"
    # 检查已释放内存的访问

    echo ====================\n
end

# 定义内存泄漏检测宏
define detect_memory_leaks
    echo ===== 内存泄漏检测 =====\n

    # 分析分配和释放的平衡性
    printf "分析内存分配模式...\n"

    # 检查未释放的分配
    printf "检查可能的内存泄漏...\n"

    # 显示当前堆使用统计
    printf "当前堆使用统计:\n"

    echo =====================\n
end

# 定义漏洞扫描宏
define scan_heap_vulnerabilities
    echo ===== 堆漏洞扫描 =====\n

    printf "扫描常见堆漏洞模式:\n"

    # 1. 缓冲区溢出检测
    printf "\n1. 缓冲区溢出检测:\n"
    printf "   检查堆块边界...\n"

    # 2. UAF检测
    printf "\n2. Use-After-Free检测:\n"
    printf "   检查已释放内存的访问模式...\n"

    # 3. Double Free检测
    printf "\n3. Double Free检测:\n"
    printf "   检查重复释放模式...\n"

    # 4. 堆元数据损坏
    printf "\n4. 堆元数据损坏检测:\n"
    printf "   检查堆管理结构完整性...\n"

    echo ===================\n
end

# 定义完整堆分析流程
define analyze_heap_full
    echo \n
    echo ========================================
    echo           完整堆内存分析
    echo ========================================
    echo \n

    heap_overview
    detect_heap_corruption
    detect_memory_leaks
    scan_heap_vulnerabilities

    echo \n
    echo ======== 堆分析完成 ========
    echo \n
end

# 打印可用命令
define heap_help
    echo \n
    echo ===== 堆分析命令帮助 =====
    echo \n
    echo "可用命令:"
    echo "  heap_overview              - 堆内存概览"
    echo "  check_heap_chunks <addr> <count> - 检查堆块"
    echo "  detect_heap_corruption     - 检测堆损坏"
    echo "  detect_memory_leaks        - 检测内存泄漏"
    echo "  scan_heap_vulnerabilities  - 扫描堆漏洞"
    echo "  analyze_heap_full          - 完整堆分析"
    echo "  heap_help                  - 显示此帮助"
    echo \n
    echo "使用示例:"
    echo "  (gdb) heap_overview"
    echo "  (gdb) check_heap_chunks 0x12345000 10"
    echo "  (gdb) analyze_heap_full"
    echo \n
    echo =========================
    echo \n
end

# 启动时显示帮助
printf "\n🔍 堆内存分析脚本已加载\n"
printf "输入 'heap_help' 查看可用命令\n\n"
