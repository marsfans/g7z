name: 功能请求
description: 提议新格式支持、新命令或新能力
labels: [enhancement]
body:
  - type: textarea
    id: feature
    attributes:
      label: 需求描述
      description: 说明希望 g7z 支持什么，以及典型使用场景
    validations:
      required: true

  - type: textarea
    id: alternative
    attributes:
      label: 现有替代方案
      description: |
        目前你是用什么工具/命令完成这件事的？
        如果是 7-Zip 的某个参数或别的工具，请写明具体命令。
    validations:
      required: true

  - type: textarea
    id: compat
    attributes:
      label: 兼容性要求
      description: |
        该能力是否需要与官方 7-Zip 保持兼容（产物需被 7-Zip 读取，
        或需能读取 7-Zip 的产物）？
    validations:
      required: false

  - type: checkboxes
    id: contrib
    attributes:
      label: 参与意愿
      options:
        - label: 我愿意提交 PR 实现该功能
          required: false
        - label: 该功能涉及新格式，我可以提供格式规范或参考实现
          required: false
