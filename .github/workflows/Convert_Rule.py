# 把三个规则产物转换成 FlClash/Clash rule-provider 形式（payload: 列表）
# 输入: rule/China-rule/China-rule.list 等，输出同目录 China-rule2.list
import os

KEEP = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME"}
FILES = [
    "rule/China-rule/China-rule.list",
    "rule/Proxy-rule/Proxy-rule.list",
    "rule/Reject-rule/Reject-rule.list",
]

for src in FILES:
    dst = src.replace(".list", "2.list")
    out, dropped = [], 0
    with open(src, encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "," not in line:
                # 纯域名行，.开头的是后缀匹配
                if line.startswith("."):
                    out.append(f"  - DOMAIN-SUFFIX,{line[1:]}")
                else:
                    out.append(f"  - DOMAIN,{line}")
                continue
            typ, val = line.split(",", 1)
            typ = typ.strip().upper()
            val = val.split(",")[0].strip()  # 去掉 no-resolve 等附加参数
            if typ in KEEP and val:
                out.append(f"  - {typ},{val}")
            else:
                dropped += 1
    with open(dst, "w", encoding="utf-8") as f:
        f.write("# 由 gqzh568/rule 自动转换，Clash rule-provider 格式\n")
        f.write("payload:\n")
        f.write("\n".join(out) + "\n")
    print(f"{dst}: {len(out)} 条，丢弃不支持类型 {dropped} 条")
