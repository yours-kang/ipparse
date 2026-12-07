cmake_minimum_required(VERSION 3.21)

# 工程名即程序名：ipparse（对应任务书 "ipparse logfile" 的用法）
project(ipparse VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# 源码里含中文注释与界面文字，强制按 UTF-8 读入、按 UTF-8 生成字符串常量，
# 否则 MinGW 在某些区域设置下会把中文编译成乱码。
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
    add_compile_options(-finput-charset=UTF-8 -fexec-charset=UTF-8)
endif()

find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets Network)
qt_standard_project_setup()

qt_add_executable(ipparse
    src/main.cpp
    src/ippacket.h
    src/ipparser.h
    src/ipparser.cpp
    src/captureworker.h
    src/captureworker.cpp
    src/mainwindow.h
    src/mainwindow.cpp
)

# 图形界面程序，不弹控制台窗口（--console / --selftest 模式会自行附加控制台）
set_target_properties(ipparse PROPERTIES WIN32_EXECUTABLE ON)

target_link_libraries(ipparse PRIVATE
    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Network
    ws2_32      # Winsock2：原始套接字、SIO_RCVALL 混杂模式
    shell32     # ShellExecuteW：权限不足时以管理员身份重启
)
