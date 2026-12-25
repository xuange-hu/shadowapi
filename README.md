# shadowapi


[![ci](https://github.com/xuange-hu/shadowapi/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/shadowapi/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/shadowapi/releases/tag/v1)

Shadow API discovery from traffic vs declared spec。零依赖 Python 3.10+，text/json 双出口共用同一份 Report，任何结论都带证据行。

## 为什么存在

Path normalization collapses digit/uuid segments to {id} before comparison. / Security enforcement is checked from the log's auth field, not from the spec declaration alone.

## 三步跑通

```bash
cd shadowapi
python -m pip install "shadowapi @ git+https://github.com/xuange-hu/shadowapi@v1"
python -m shadowapi --spec config/example-spec.json --log config/example.log
python -m shadowapi --spec config/example-spec.json --log config/example.log --format json
python -m shadowapi --spec config/example-spec.json --log config/example.log --fail-on critical
```

第一条命令输出：

```text
shadowapi report
  spec paths  : 2
  requests    : 3
  findings    : 5
  [critical] SA003 access.log:3 security not enforced
             evidence: GET /users 401 auth=no spec_security=true
  [high    ] SA001 access.log:1 undocumented endpoint
             evidence: GET /users/123 200 auth=yes
  [high    ] SA001 access.log:2 undocumented endpoint
             evidence: GET /internal/debug 200 auth=no
  [medium  ] SA004 access.log:3 undeclared status code
             evidence: GET /users 401 auth=no declared=200
  [info    ] SA005 access.log:0 spec path never observed
             evidence: spec_path=/health never observed
  note: path normalization is heuristic; review each undocumented endpoint before blocking
```

## 输出

- text：人读报告，含每条 finding 的证据行与 note。
- json：机器消费，字段与 text 来自同一对象；`--fail-on` 控制 findings 退出码；解析或 I/O 错误固定退出 2。
- 零命中时强制输出 note："未命中不等于安全"。

## 设计要点

- Path normalization collapses digit/uuid segments to {id} before comparison.
- Security enforcement is checked from the log's auth field, not from the spec declaration alone.
- Declared-but-never-observed paths are emitted as info, closing the coverage side of the loop.

## 许可

MIT
