package scan

// permInfo explains one Android permission in plain words.
type permInfo struct {
	Label  string
	Why    string
	Weight int
}

var dangerousPerms = map[string]permInfo{
	"android.permission.READ_CONTACTS":                        {"Contacts", "Reads your contact list.", 8},
	"android.permission.WRITE_CONTACTS":                       {"Contacts", "Changes your contact list.", 6},
	"android.permission.READ_SMS":                             {"SMS", "Reads your text messages.", 10},
	"android.permission.SEND_SMS":                             {"SMS", "Sends text messages. This can cost money.", 10},
	"android.permission.RECEIVE_SMS":                          {"SMS", "Reads incoming text messages.", 8},
	"android.permission.RECEIVE_MMS":                          {"SMS", "Reads incoming picture messages.", 6},
	"android.permission.READ_CALL_LOG":                        {"Call log", "Reads your call history.", 10},
	"android.permission.WRITE_CALL_LOG":                       {"Call log", "Changes your call history.", 8},
	"android.permission.CALL_PHONE":                           {"Phone", "Can make calls without asking.", 6},
	"android.permission.READ_PHONE_STATE":                     {"Phone state", "Reads phone and SIM details.", 6},
	"android.permission.READ_PHONE_NUMBERS":                   {"Phone number", "Reads your phone number.", 4},
	"android.permission.CAMERA":                               {"Camera", "Uses the camera.", 6},
	"android.permission.RECORD_AUDIO":                         {"Microphone", "Records sound.", 8},
	"android.permission.ACCESS_FINE_LOCATION":                 {"Location", "Knows your exact location.", 8},
	"android.permission.ACCESS_COARSE_LOCATION":               {"Location", "Knows your approximate location.", 4},
	"android.permission.ACCESS_BACKGROUND_LOCATION":           {"Location", "Tracks location in the background.", 10},
	"android.permission.READ_EXTERNAL_STORAGE":                {"Files", "Reads files on your phone.", 6},
	"android.permission.WRITE_EXTERNAL_STORAGE":               {"Files", "Changes files on your phone.", 6},
	"android.permission.READ_MEDIA_IMAGES":                    {"Photos", "Reads your photos.", 6},
	"android.permission.READ_MEDIA_VIDEO":                     {"Videos", "Reads your videos.", 4},
	"android.permission.READ_MEDIA_AUDIO":                     {"Audio files", "Reads your audio files.", 4},
	"android.permission.SYSTEM_ALERT_WINDOW":                  {"Draw over other apps", "Can show windows on top of other apps.", 10},
	"android.permission.REQUEST_INSTALL_PACKAGES":             {"Install apps", "Can install other apps.", 10},
	"android.permission.QUERY_ALL_PACKAGES":                   {"Installed apps", "Can see every app on your phone.", 6},
	"android.permission.RECEIVE_BOOT_COMPLETED":               {"Startup", "Starts itself when the phone turns on.", 4},
	"android.permission.BIND_ACCESSIBILITY_SERVICE":           {"Accessibility", "Can read the screen and act for you.", 20},
	"android.permission.BIND_DEVICE_ADMIN":                    {"Device admin", "Can lock or erase the phone.", 20},
	"android.permission.PACKAGE_USAGE_STATS":                  {"App usage", "Can see which apps you use.", 6},
	"android.permission.GET_ACCOUNTS":                         {"Accounts", "Sees accounts on your phone.", 4},
	"android.permission.READ_CALENDAR":                        {"Calendar", "Reads your calendar.", 4},
	"android.permission.WRITE_CALENDAR":                       {"Calendar", "Changes your calendar.", 4},
	"android.permission.POST_NOTIFICATIONS":                   {"Notifications", "Can send notifications.", 1},
	"android.permission.FOREGROUND_SERVICE":                   {"Background service", "Runs in the background.", 2},
	"android.permission.INTERNET":                             {"Internet", "Uses the internet.", 0},
	"android.permission.ACCESS_NETWORK_STATE":                 {"Network state", "Checks network status.", 0},
	"android.permission.WAKE_LOCK":                            {"Wake lock", "Keeps the phone awake.", 1},
	"android.permission.VIBRATE":                              {"Vibration", "Can vibrate the phone.", 0},
	"android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": {"Battery", "Asks to run without battery limits.", 4},
	"android.permission.SCHEDULE_EXACT_ALARM":                 {"Alarms", "Can set exact alarms.", 2},
	"android.permission.USE_BIOMETRIC":                        {"Biometrics", "Uses fingerprint or face unlock.", 2},
	"android.permission.MANAGE_EXTERNAL_STORAGE":              {"All files", "Can read and change all files.", 12},
	"android.permission.BODY_SENSORS":                         {"Sensors", "Reads body sensors.", 4},
	"android.permission.READ_MEDIA_VISUAL_USER_SELECTED":      {"Photos", "Reads selected photos.", 2},
}

// trackerSig matches a known tracking or advertising library by its package prefix.
type trackerSig struct {
	Name   string
	Prefix string
}

var trackerSigs = []trackerSig{
	{"Google Analytics", "com/google/android/gms/analytics"},
	{"Google Analytics", "com/google/android/gms/measurement"},
	{"Google Mobile Ads", "com/google/android/gms/ads"},
	{"Google Firebase", "com/google/firebase"},
	{"Google Play Services", "com/google/android/gms"},
	{"Facebook Ads", "com/facebook/ads"},
	{"Facebook Analytics", "com/facebook/appevents"},
	{"Facebook Login", "com/facebook/login"},
	{"AppsFlyer", "com/appsflyer"},
	{"Adjust", "com/adjust/sdk"},
	{"Unity Ads", "com/unity3d/ads"},
	{"AppLovin", "com/applovin"},
	{"MoPub", "com/mopub"},
	{"ironSource", "com/ironsource"},
	{"Vungle", "com/vungle"},
	{"Chartboost", "com/chartboost"},
	{"StartApp", "com/startapp"},
	{"OneSignal", "com/onesignal"},
	{"Amplitude", "com/amplitude"},
	{"Mixpanel", "com/mixpanel"},
	{"Segment", "com/segment/analytics"},
	{"Branch", "io/branch"},
	{"Crashlytics", "com/crashlytics"},
	{"Bugsnag", "com/bugsnag"},
	{"Sentry", "io/sentry"},
	{"CleverTap", "com/clevertap"},
	{"MoEngage", "com/moengage"},
	{"WebEngage", "com/webengage"},
	{"Huawei Ads", "com/huawei/hms/ads"},
	{"Huawei Analytics", "com/huawei/hms/analytics"},
	{"Pangle", "com/bytedance/sdk"},
	{"Pangle", "com/pangle"},
	{"TikTok SDK", "com/tiktok"},
	{"Snap SDK", "com/snapchat"},
	{"Twitter SDK", "com/twitter"},
	{"LinkedIn SDK", "com/linkedin"},
	{"Yandex Metrica", "com/yandex/metrica"},
	{"Umeng", "com/umeng"},
	{"Tencent SDK", "com/tencent"},
	{"Baidu SDK", "com/baidu"},
	{"Pushwoosh", "com/pushwoosh"},
	{"Airship", "com/urbanairship"},
	{"Braze", "com/braze"},
	{"Braze", "com/appboy"},
	{"Kochava", "com/kochava"},
	{"Singular", "com/singular"},
	{"Tenjin", "com/tenjin"},
	{"Flurry", "com/flurry"},
	{"Localytics", "com/localytics"},
	{"Countly", "com/countly"},
	{"Instabug", "com/instabug"},
	{"Datadog", "com/datadog"},
	{"New Relic", "com/newrelic"},
	{"Optimizely", "com/optimizely"},
	{"Amazon Ads", "com/amazon/device/ads"},
}

// apiRule looks for code signatures inside DEX files.
type apiRule struct {
	Key      string
	Name     string
	Severity string
	Why      string
	Patterns []string
}

var apiRules = []apiRule{
	{
		Key: "accessibility", Name: "Accessibility service code", Severity: "high",
		Why:      "Can read the screen and tap for the user. Common in banking trojans and scam apps.",
		Patterns: []string{"Landroid/accessibilityservice/AccessibilityService;", "android.accessibilityservice.AccessibilityService"},
	},
	{
		Key: "device_admin", Name: "Device admin code", Severity: "high",
		Why:      "Can lock or wipe the phone.",
		Patterns: []string{"Landroid/app/admin/DeviceAdminReceiver;", "android.app.action.DEVICE_ADMIN_ENABLED"},
	},
	{
		Key: "dynamic_code", Name: "Dynamic code loading", Severity: "high",
		Why:      "Loads code that is not in the app file. It can hide what the app really does.",
		Patterns: []string{"Ldalvik/system/DexClassLoader;", "Ldalvik/system/PathClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;", "DexClassLoader"},
	},
	{
		Key: "shell", Name: "Runs shell commands", Severity: "medium",
		Why:      "Can run system commands.",
		Patterns: []string{"Ljava/lang/Runtime;->exec", "Runtime;->exec"},
	},
	{
		Key: "device_ids", Name: "Reads device IDs", Severity: "medium",
		Why:      "Reads hardware IDs that can track the phone across apps.",
		Patterns: []string{"getDeviceId", "getImei", "getMeid", "getSubscriberId", "getSimSerialNumber", "getLine1Number"},
	},
	{
		Key: "installed_apps", Name: "Lists installed apps", Severity: "medium",
		Why:      "Can see which other apps are on the phone.",
		Patterns: []string{"getInstalledPackages", "getInstalledApplications"},
	},
	{
		Key: "js_bridge", Name: "WebView JavaScript bridge", Severity: "medium",
		Why:      "Lets web pages call app code. A common attack path when the page is not trusted.",
		Patterns: []string{"addJavascriptInterface"},
	},
	{
		Key: "screen_capture", Name: "Screen capture", Severity: "medium",
		Why:      "Can record the screen.",
		Patterns: []string{"Landroid/media/projection/MediaProjectionManager;", "MediaProjectionManager"},
	},
	{
		Key: "sms_code", Name: "SMS sending code", Severity: "high",
		Why:      "Code that sends text messages.",
		Patterns: []string{"Landroid/telephony/SmsManager;", "sendTextMessage", "sendMultipartTextMessage"},
	},
	{
		Key: "overlay", Name: "Overlay window code", Severity: "medium",
		Why:      "Can draw over other apps. Often used for fake login screens.",
		Patterns: []string{"TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "TYPE_SYSTEM_OVERLAY"},
	},
	{
		Key: "clipboard", Name: "Clipboard access", Severity: "low",
		Why:      "Can read or change the clipboard.",
		Patterns: []string{"Landroid/content/ClipboardManager;"},
	},
	{
		Key: "root", Name: "Root check", Severity: "low",
		Why:      "Checks if the phone is rooted.",
		Patterns: []string{"su -c", "/system/xbin/su", "/system/bin/su"},
	},
}

// noiseDomains are common framework and schema hosts that are not useful to show.
var noiseDomains = map[string]bool{
	"schemas.android.com":   true,
	"w3.org":                true,
	"ns.adobe.com":          true,
	"xmlpull.org":           true,
	"xml.org":               true,
	"json.org":              true,
	"apache.org":            true,
	"example.com":           true,
	"localhost":             true,
	"127.0.0.1":             true,
	"0.0.0.0":               true,
	"android.com":           true,
	"java.com":              true,
	"oracle.com":            true,
	"ietf.org":              true,
	"rfc-editor.org":        true,
	"google.com":            true,
	"gstatic.com":           true,
	"googleapis.com":        true,
	"googlesyndication.com": true,
	"doubleclick.net":       true,
	"google-analytics.com":  true,
	"crashlytics.com":       true,
	"facebook.com":          true,
	"fb.me":                 true,
}
