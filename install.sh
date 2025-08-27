#!/bin/bash

# Shadow Stack 安装脚本
# 将影子栈编译器添加到系统环境变量中

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/usr/local/bin"
SCRIPT_NAME="shadow"

echo "=== Shadow Stack 编译器安装程序 ==="
echo

# 检查权限
if [[ $EUID -eq 0 ]]; then
    echo "检测到 root 权限，将安装到系统目录: $INSTALL_DIR"
    INSTALL_DIR="/usr/local/bin"
else
    echo "非 root 用户，将安装到用户目录: ~/.local/bin"
    INSTALL_DIR="$HOME/.local/bin"
    mkdir -p "$INSTALL_DIR"
fi

# 复制脚本
echo "正在安装影子栈编译器..."
cp "$SCRIPT_DIR/shadow" "$INSTALL_DIR/$SCRIPT_NAME"
chmod +x "$INSTALL_DIR/$SCRIPT_NAME"

# 检查是否已经在PATH中
if [[ ":$PATH:" == *":$INSTALL_DIR:"* ]]; then
    echo "$INSTALL_DIR 已经在 PATH 中"
else
    echo "⚠️  需要将 $INSTALL_DIR 添加到 PATH 中"
    echo "请在 ~/.bashrc 或 ~/.zshrc 中添加以下行："
    echo "export PATH=\"$INSTALL_DIR:\$PATH\""
    echo
    echo "或者运行以下命令立即生效:"
    echo "echo 'export PATH=\"$INSTALL_DIR:\$PATH\"' >> ~/.bashrc"
    echo "source ~/.bashrc"
fi

echo
echo "=== 安装完成 ==="
echo "现在您可以在任何地方使用以下命令:"
echo "  $SCRIPT_NAME -shadow 源文件.c -o 输出文件"
echo "  $SCRIPT_NAME -shadow-debug 源文件.c -o 输出文件"
echo "  $SCRIPT_NAME -shadow-help"
echo
echo "测试安装:"
echo "  $SCRIPT_NAME -shadow-help"
