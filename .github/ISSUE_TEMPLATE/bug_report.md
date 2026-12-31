name: Bug 报告
description: 报告 g7z 的功能缺陷或异常行为
labels: [bug]
body:
  - type: markdown
    attributes:
      value: |
        感谢反馈！请尽量提供可复现的最小示例。

  - type: input
    id: version
    attributes:
      label: g7z 版本
      placeholder: "g7z 1.0.0 (或 go install ... 的提交哈希)"
    validations:
      required: true

  - type: input
    id: os
    attributes:
      label: 操作系统与架构
      placeholder: "Windows 11 x64 / macOS 14 arm64 / Ubuntu 24.04 x64"
    validations:
      required: true

  - type: textarea
    id: repro
    attributes:
      label: 复现步骤
      description: 完整的命令行序列，包含输入文件构造方式
      placeholder: |
        g7z a test.7z ./data -mx5
        g7z x test.7z -oout
    validations:
      required: true

  - type: textarea
    id: expected
    attributes:
      label: 期望行为
    validations:
      required: true

  - type: textarea
    id: actual
    attributes:
      label: 实际输出
      description: 完整的错误信息与退出码
      render: shell
    validations:
      required: true

  - type: textarea
    id: versionref
    attributes:
      label: 与官方 7-Zip 的对比
      description: |
        若问题涉及归档兼容性，请附上官方 7-Zip（7z t / 7z x）的行为对比。
        这对定位格式兼容问题帮助很大。
      render: shell

  - type: checkboxes
    id: checks
    attributes:
      label: 补充确认
      options:
        - label: 我确认这是 g7z 的问题，而非官方 7-Zip 的行为差异
          required: false
        - label: 我已附带最小复现用的样例数据（或生成它的脚本）
          required: false
