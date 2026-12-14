package com.renzo.idscanner;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.animation.ValueAnimator;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.PathMeasure;
import android.graphics.RadialGradient;
import android.graphics.LinearGradient;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Bundle;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.text.TextUtils;
import android.text.InputType;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.GridLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import android.webkit.WebSettings;

import java.io.IOException;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.ConcurrentHashMap;

/** RENZO ID Scanner. GAID and APK SDK detection work without root; private-data extraction is optional. */
public class MainActivity extends Activity {
    private static final int BLACK = Color.rgb(0, 0, 0);
    private static final int WHITE = Color.rgb(250, 250, 252);
    private static final int MUTED = Color.rgb(184, 190, 201);
    private static final int PANEL_TEXT = Color.rgb(238, 241, 247);
    private static final int REFRESHING_TEXT = 0xFF9E9E9E;
    private static final String STATE_PREFS = "renzo_state";
    private static final String ROOT_VERIFIED = "root_verified";
    private static final String INTRO_SHOWN = "team_cashauro_intro_shown";
    private static final String SDK_CACHE_PREFIX = "sdk_scan_v6::";
    private static final String SDK_CLASSIFICATION_CACHE_VERSION_KEY =
            "sdk_classification_cache_version";
    private static final int SDK_CLASSIFICATION_CACHE_VERSION = 6;
    private static final String FIRST_SELECTION_PREF_PREFIX = "first_user_selection::";
    private static final long CACHED_SELECTION_TRANSITION_MS = 150L;
    private static final android.view.animation.Interpolator FAST_OUT_SLOW_IN =
            new android.view.animation.PathInterpolator(0.4f, 0f, 0.2f, 1f);


    private static final class Item {
        String label;
        String pkg;
        String sourceDir;
        String[] splitSourceDirs;
        long lastUpdateTime;
        long firstInstallTime;
        boolean scanComplete;
        Drawable icon;
        List<String> detectedProviders = Collections.emptyList();
        List<String> rootProviders = Collections.emptyList();
    }

    private static final class SdkScanResult {
        final Item item;
        final List<String> providers;

        SdkScanResult(Item item, List<String> providers) {
            this.item = item;
            this.providers = providers == null ? Collections.emptyList() : providers;
        }
    }

    private static final class AppTile {
        final FrameLayout root;
        final TextView name;
        final TextView provider;
        final View selectedMark;
        final ImageView icon;

        AppTile(FrameLayout root, TextView name, TextView provider,
                View selectedMark, ImageView icon) {
            this.root = root;
            this.name = name;
            this.provider = provider;
            this.selectedMark = selectedMark;
            this.icon = icon;
        }
    }
    
    /** Gold smile-curve selection cap integrated into the tile's upper frame. */
    private final class SelectedNotchView extends View {
        private final Paint fill = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint edge = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint label = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path cap = new Path();
        private final Path smile = new Path();

        SelectedNotchView(Context context) {
            super(context);
            fill.setColor(0xFF261E0B);
            fill.setStyle(Paint.Style.FILL);
            edge.setColor(0xFFD4AF37);
            edge.setStyle(Paint.Style.STROKE);
            edge.setStrokeWidth(dp(1.35f));
            edge.setStrokeCap(Paint.Cap.ROUND);
            edge.setStrokeJoin(Paint.Join.ROUND);
            label.setColor(0xFFF5D061);
            label.setTextSize(dp(8.7f));
            label.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
            label.setTextAlign(Paint.Align.CENTER);
            setClickable(false);
            setFocusable(false);
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth();
            float shoulder = dp(12f);
            float depth = dp(21f);
            if (w <= 0f || getHeight() <= 0) return;

            cap.reset();
            cap.moveTo(0f, 0f);
            cap.lineTo(w, 0f);
            cap.lineTo(w, shoulder);
            cap.cubicTo(w * 0.73f, shoulder, w * 0.69f, depth,
                    w * 0.50f, depth);
            cap.cubicTo(w * 0.31f, depth, w * 0.27f, shoulder,
                    0f, shoulder);
            cap.close();
            canvas.drawPath(cap, fill);

            smile.reset();
            smile.moveTo(0f, shoulder);
            smile.cubicTo(w * 0.27f, shoulder, w * 0.31f, depth,
                    w * 0.50f, depth);
            smile.cubicTo(w * 0.69f, depth, w * 0.73f, shoulder,
                    w, shoulder);
            canvas.drawPath(smile, edge);

            Paint.FontMetrics fm = label.getFontMetrics();
            float baseline = (getHeight() - (fm.ascent + fm.descent)) * 0.5f;
            canvas.drawText("✓ SELECTED", w * 0.5f, baseline, label);
        }
    }


    private static final class SessionLogEntry {
        final String id;
        final String appName;
        final String packageName;
        volatile String provider;
        final String createdAt;
        final long startedNanos;
        volatile String status;
        volatile String summary;
        volatile String report;
        volatile long elapsedMs;
        volatile boolean inventoryLoading;
        volatile boolean inventoryLoaded;

        SessionLogEntry(String appName, String packageName, String provider,
                        String status, String summary, String report) {
            this.id = packageName + "#" + System.nanoTime();
            this.appName = appName == null ? packageName : appName;
            this.packageName = packageName;
            this.provider = provider == null ? "unknown" : provider;
            this.status = status == null ? "RUNNING" : status;
            this.summary = summary == null ? "" : summary;
            this.report = report == null ? "" : report;
            this.createdAt = new java.text.SimpleDateFormat(
                    "HH:mm:ss", java.util.Locale.US).format(new java.util.Date());
            this.startedNanos = System.nanoTime();
            this.inventoryLoaded = this.report.contains("ON-DEMAND FULL FILE INVENTORY")
                    || this.report.contains("FILE INVENTORY • PATH");
        }
    }

    private static final class MetricCard {
        final LinearLayout root;
        final TextView heading;
        final TextView value;
        MetricCard(LinearLayout root, TextView heading, TextView value) {
            this.root = root;
            this.heading = heading;
            this.value = value;
        }
    }

    private final Handler refreshHandler = new Handler(Looper.getMainLooper());
    private boolean isScanning;
    private long refreshingStartedNanos;
    private int refreshDots = 1;
    private final Runnable refreshTicker = new Runnable() {
        @Override public void run() {
            if (!isScanning || !appScreenVisible || isFinishing() || isDestroyed()) return;
            refreshDots = ScanStatus.nextRefreshFrame(refreshDots);
            renderRefreshingIndicator();
            refreshHandler.postDelayed(this, 350L);
        }
    };

    private final ExecutorService workers = Executors.newFixedThreadPool(2);
    // Keep package-manager refreshes isolated from root/DEX scans so UPDATE APPS stays responsive.
    private final ExecutorService appListWorker = Executors.newSingleThreadExecutor();
    // Separate package scans survive navigation; duplicate requests for one package are coalesced.
    private final ExecutorService selectionWorker = Executors.newFixedThreadPool(2);
    private final ConcurrentHashMap<String, Future<?>> activeSelectionTasksByPackage =
            new ConcurrentHashMap<>();
    private final Object selectionRootScanLock = new Object();
    // Full package inventories are serialized to avoid overlapping long root file walks.
    private final ExecutorService diagnosticInventoryWorker = Executors.newSingleThreadExecutor();
    // Root pre-warming runs silently and serially; a foreground selection cancels it immediately.
    private final ExecutorService bgPrewarmExecutor = Executors.newSingleThreadExecutor();
    // Two independent DEX readers classify APKs concurrently without blocking root extraction.
    private final ExecutorService sdkScanWorkers = Executors.newFixedThreadPool(2);
    private final Set<Future<?>> activeSdkScanTasks =
            Collections.synchronizedSet(new HashSet<>());
    private final Map<String, Future<?>> activeSdkScanByPackage =
            Collections.synchronizedMap(new HashMap<>());
    private volatile Future<?> activeSelectionTask;
    private volatile Future<?> activePrewarmTask;
    private volatile boolean prewarmPauseRequested;
    private volatile long prewarmGeneration;
    private final Set<String> prewarmedProviderKeys =
            Collections.synchronizedSet(new HashSet<>());
    // Catalog and APK SDK classification run while the branded intro is playing.
    private Future<List<Item>> startupCatalogTask;
    private volatile Future<?> startupDexTask;
    private volatile boolean startupPreparationRunning;
    private volatile List<Item> startupCatalogSnapshot;
    private final List<Item> items = new ArrayList<>();
    private final Map<String, AppTile> appTiles = new HashMap<>();
    private String lastVisualSelectionPackage;
    private final Set<String> appNotOpenedPackages = ConcurrentHashMap.newKeySet();
    private FrameLayout appNotOpenedBanner;
    private ImageView appNotOpenedIcon;
    private ValueAnimator appNotOpenedIconPulse;
    private Runnable hideAppNotOpenedBanner;
    private RecordStore store;
    private SharedPreferences state;
    private FrameLayout host;
    private int rootSystemTopInset;
    private int rootSystemBottomInset;
    private LinearLayout page;
    private GridLayout appGrid;
    private TextView appCount;
    private TextView scanStatus;
    private LinearLayout statusPanel;
    private TextView scanStatusIcon;
    private TextView statusDivider;
    private TextView statusBrand;
    private TextView updateAppsButton;
    private TextView checkRootButton;
    private Dialog liveLogsDialog;
    private LinearLayout liveLogsRows;
    private TextView liveLogsDetails;
    private TextView liveLogsCount;
    private String selectedSessionLogId;
    private final List<SessionLogEntry> sessionLogs =
            Collections.synchronizedList(new ArrayList<>());
    private volatile SessionLogEntry activeSessionLogEntry;
    private TextView selectedAppText;
    private String appSearchQuery = "";
    private LinearLayout providerSelectorRow;
    private LinearLayout secondaryProviderRow;
    private LinearLayout singularPanel;
    private TextView singularInstallValue;
    private TextView singularSdidValue;
    private LinearLayout metricsRow;
    private MetricCard gaidCard;
    private MetricCard adjustGaidCard;
    private MetricCard providerCard;
    private MetricCard fullExportCard;
    private volatile String gaidValue;
    private volatile String defaultAppsFlyerUserAgent;
    private String selectedGaidValue;
    private Item selectedItem;
    private String selectedProvider;
    private boolean selectedProviderManuallyChosen;
    private String selectedProviderId;
    private String selectedFullExport;
    private String selectedSingularInstallId;
    private String selectedSingularSdid;
    private final Set<String> singularInstallScanAttempted =
            Collections.synchronizedSet(new HashSet<>());
    private boolean appScreenVisible;
    private boolean appListRefreshRunning;
    private boolean appListRefreshQueued;
    // Prevent duplicate APK-only SDK classification while a refreshed grid is being published.
    private final Set<String> refreshSdkScanPackages =
            Collections.synchronizedSet(new HashSet<>());
    private volatile long selectionGeneration;
    private volatile boolean rootCheckInProgress;
    private volatile String lastRootDiagnostic = "ROOT NOT CHECKED";
    private volatile String lastDebugLog = "";
    private volatile long debugLogWriteGeneration;
    private final Object debugLogWriteLock = new Object();
    private volatile int lastRootScannedPackages;
    private volatile int lastRootRecordCount;
    private boolean rootGateVisible;
    private TextView gateStatus;
    private TextView gateCheckButton;
    private TextView gateContinueButton;
    private StarGlintView brandStarGlint;
    private boolean brandSparklePlayed;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new RecordStore(this);
        state = getSharedPreferences(STATE_PREFS, MODE_PRIVATE);
        resetLegacySdkClassificationCacheIfNeeded();
        Window window = getWindow();
        window.setStatusBarColor(Color.TRANSPARENT);
        window.setNavigationBarColor(Color.TRANSPARENT);
        if (Build.VERSION.SDK_INT >= 29) {
            window.setStatusBarContrastEnforced(false);
            window.setNavigationBarContrastEnforced(false);
        }
        window.getDecorView().setSystemUiVisibility(
                View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                        | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN
                        | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        host = new FrameLayout(this);
        host.addView(new RenzoBackgroundView(this), new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(host);
        host.setOnApplyWindowInsetsListener((view, insets) -> {
            rootSystemTopInset = insets.getSystemWindowInsetTop();
            rootSystemBottomInset = insets.getSystemWindowInsetBottom();
            return insets;
        });
        host.requestApplyInsets();

        // Warm device identifiers during the intro so Adjust selection is ready immediately.
        fetchGaid();
        // Warm Android's actual WebView default UA during the intro, without blocking UI.
        preloadDefaultAppsFlyerUserAgent();
        // Enumerate launcher apps and classify their APK SDKs during the intro.
        // Private app-data extraction is deferred until one app is selected.
        preloadStartupCatalog();
        showBrandIntro();
    }

    private void preloadDefaultAppsFlyerUserAgent() {
        workers.execute(() -> {
            String webViewAgent = null;
            try {
                webViewAgent = WebSettings.getDefaultUserAgent(getApplicationContext());
            } catch (RuntimeException ignored) {
                // Use the system HTTP agent below when WebView is unavailable.
            }
            String systemAgent = null;
            try {
                systemAgent = System.getProperty("http.agent");
            } catch (SecurityException ignored) {
                // The WebView value remains preferred when available.
            }
            defaultAppsFlyerUserAgent =
                    SelectionExport.defaultUserAgent(webViewAgent, systemAgent);
        });
    }

    /** Applies a real device UA only when the selected app stores no UA. */
    private String completeAppsFlyerUserAgent(String provider, String record) {
        if (!Provider.APPSFLYER.equals(provider) || TextUtils.isEmpty(record)
                || !TextUtils.isEmpty(SelectionExport.userAgent(record))) return record;
        String fallback = defaultAppsFlyerUserAgent;
        if (TextUtils.isEmpty(fallback)) {
            String webViewAgent = null;
            try {
                webViewAgent = WebSettings.getDefaultUserAgent(getApplicationContext());
            } catch (RuntimeException ignored) {
                // Continue to System.getProperty("http.agent").
            }
            String systemAgent = null;
            try {
                systemAgent = System.getProperty("http.agent");
            } catch (SecurityException ignored) {
                // Both system sources can be unavailable on restricted Android builds.
            }
            fallback = SelectionExport.defaultUserAgent(webViewAgent, systemAgent);
            if (!TextUtils.isEmpty(fallback)) defaultAppsFlyerUserAgent = fallback;
        }
        return SelectionExport.withDefaultUserAgent(record, fallback);
    }


    private void animateEntrance(View view) {
        view.animate().cancel();
        view.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        view.setAlpha(0f);
        view.setTranslationY(dp(12));
        view.animate().alpha(1f).translationY(0f).setDuration(220L)
                .setInterpolator(FAST_OUT_SLOW_IN)
                .withEndAction(() -> view.setLayerType(View.LAYER_TYPE_NONE, null))
                .start();
    }

    /** Cross-fades the old screen while the new surface rises by 12dp. */
    private void animateCrossFade(View outgoing, View incoming) {
        incoming.animate().cancel();
        incoming.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        incoming.setAlpha(0f);
        incoming.setTranslationY(dp(12));
        incoming.animate().alpha(1f).translationY(0f).setDuration(220L)
                .setInterpolator(FAST_OUT_SLOW_IN)
                .withEndAction(() -> incoming.setLayerType(View.LAYER_TYPE_NONE, null))
                .start();
        if (outgoing == null || outgoing == incoming || outgoing.getParent() != host) return;
        outgoing.animate().cancel();
        outgoing.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        outgoing.animate().alpha(0f).setDuration(220L)
                .setInterpolator(FAST_OUT_SLOW_IN)
                .withEndAction(() -> {
                    if (outgoing.getParent() == host) host.removeView(outgoing);
                    outgoing.setAlpha(1f);
                    outgoing.setTranslationY(0f);
                    outgoing.setLayerType(View.LAYER_TYPE_NONE, null);
                }).start();
    }

    private void setSingularPanelVisible(boolean visible) {
        if (singularPanel == null) return;
        if (visible && singularPanel.getVisibility() == View.VISIBLE
                && singularPanel.getAlpha() >= 0.99f && singularPanel.getScaleY() >= 0.99f) return;
        if (!visible && singularPanel.getVisibility() != View.VISIBLE) return;
        singularPanel.animate().cancel();
        singularPanel.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        singularPanel.setPivotY(0f);
        if (visible) {
            if (singularPanel.getVisibility() != View.VISIBLE) {
                singularPanel.setAlpha(0f);
                singularPanel.setScaleY(0.94f);
                singularPanel.setVisibility(View.VISIBLE);
            }
            singularPanel.animate().alpha(1f).scaleY(1f).setDuration(180L)
                    .setInterpolator(FAST_OUT_SLOW_IN)
                    .withEndAction(() -> singularPanel.setLayerType(View.LAYER_TYPE_NONE, null))
                    .start();
        } else {
            singularPanel.animate().alpha(0f).scaleY(0.94f).setDuration(180L)
                    .setInterpolator(FAST_OUT_SLOW_IN)
                    .withEndAction(() -> {
                        singularPanel.setVisibility(View.GONE);
                        singularPanel.setAlpha(1f);
                        singularPanel.setScaleY(1f);
                        singularPanel.setLayerType(View.LAYER_TYPE_NONE, null);
                    }).start();
        }
    }

    private void animateSelectionNotch(View notch, boolean selected) {
        if (selected) {
            notch.animate().cancel();
            notch.setLayerType(View.LAYER_TYPE_NONE, null);
            notch.setVisibility(View.VISIBLE);
            notch.setAlpha(1f);
            notch.setTranslationY(0f);
            notch.bringToFront();
        } else {
            if (notch.getVisibility() != View.VISIBLE) return;
            notch.animate().cancel();
            notch.setLayerType(View.LAYER_TYPE_HARDWARE, null);
            notch.animate().alpha(0f).translationY(-dp(2)).setDuration(120L)
                    .setInterpolator(FAST_OUT_SLOW_IN)
                    .withEndAction(() -> {
                        notch.setVisibility(View.GONE);
                        notch.setAlpha(1f);
                        notch.setTranslationY(0f);
                        notch.setLayerType(View.LAYER_TYPE_NONE, null);
                    }).start();
        }
    }
    private void attachTactileFeedback(View target) {
        target.setOnTouchListener((view, event) -> {
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                view.animate().cancel();
                view.setLayerType(View.LAYER_TYPE_HARDWARE, null);
                view.animate().scaleX(0.975f).scaleY(0.975f).setDuration(60L)
                        .setInterpolator(FAST_OUT_SLOW_IN).start();
            } else if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) {
                view.animate().cancel();
                view.animate().scaleX(1f).scaleY(1f).setDuration(60L)
                        .setInterpolator(FAST_OUT_SLOW_IN)
                        .withEndAction(() -> view.setLayerType(View.LAYER_TYPE_NONE, null))
                        .start();
            }
            return false;
        });
    }

    private void setTextWithFade(TextView target, CharSequence value) {
        if (target == null || TextUtils.equals(target.getText(), value)) return;
        target.animate().cancel();
        target.setAlpha(1f);
        if (!target.isShown() || !target.isLaidOut()) {
            target.setText(value);
            return;
        }
        target.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        target.animate().alpha(0.35f).setDuration(70L)
                .setInterpolator(FAST_OUT_SLOW_IN)
                .withEndAction(() -> {
                    target.setText(value);
                    target.animate().alpha(1f).setDuration(70L)
                            .setInterpolator(FAST_OUT_SLOW_IN)
                            .withEndAction(() -> target.setLayerType(View.LAYER_TYPE_NONE, null))
                            .start();
                }).start();
    }

    private void showBrandIntro() {
        FrameLayout intro = new FrameLayout(this);
        intro.setBackgroundColor(BLACK);
        host.addView(intro, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.VERTICAL);
        brand.setGravity(Gravity.CENTER);
        brand.setPadding(dp(14), dp(18), dp(14), dp(18));
        intro.addView(brand, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.renzo_aura_logo);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        logo.setAdjustViewBounds(true);
        logo.setElevation(dp(8));
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(292), dp(292));
        logoLp.bottomMargin = dp(8);
        brand.addView(logo, logoLp);
        SignatureRevealView signature = new SignatureRevealView(this);
        LinearLayout.LayoutParams signatureLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(76));
        signatureLp.topMargin = dp(6);
        brand.addView(signature, signatureLp);
        logo.setScaleX(0.94f);
        logo.setScaleY(0.94f);
        animateEntrance(intro);
        logo.animate().scaleX(1f).scaleY(1f).setDuration(720L)
                .setInterpolator(FAST_OUT_SLOW_IN).start();
        intro.postDelayed(() -> {
            if (isFinishing() || isDestroyed()) return;
            showRootGate();
            checkRootFromGate();
        }, 2550L);
    }

    private final class SignatureRevealView extends View {
        private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint underlinePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path flourish = new Path();
        private final String signature = "#Team_Cashauro";
        private float reveal;

        SignatureRevealView(Context context) {
            super(context);
            setLayerType(View.LAYER_TYPE_SOFTWARE, null);
            textPaint.setTextAlign(Paint.Align.LEFT);
            textPaint.setTypeface(Typeface.create("cursive", Typeface.BOLD_ITALIC));
            textPaint.setTextSize(dp(30));
            textPaint.setShader(new LinearGradient(0, 0, 0, dp(46),
                    new int[]{0xFFFFF4C2, 0xFFE4BC4B, 0xFF9A7023},
                    null, Shader.TileMode.CLAMP));
            textPaint.setShadowLayer(dp(7), 0, dp(2), 0x887A5718);
            underlinePaint.setStyle(Paint.Style.STROKE);
            underlinePaint.setStrokeCap(Paint.Cap.ROUND);
            underlinePaint.setStrokeJoin(Paint.Join.ROUND);
            underlinePaint.setStrokeWidth(dp(1.7f));
            underlinePaint.setShader(new LinearGradient(0, 0, getResources().getDisplayMetrics().widthPixels,
                    0, new int[]{0xFF9A7023, 0xFFFFE9A0, 0xFFD4AF37},
                    null, Shader.TileMode.CLAMP));
            ValueAnimator animator = ValueAnimator.ofFloat(0f, 1f);
            animator.setDuration(1850);
            animator.addUpdateListener(value -> {
                reveal = (Float) value.getAnimatedValue();
                invalidate();
            });
            animator.start();
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float width = textPaint.measureText(signature);
            float x = (getWidth() - width) / 2f;
            float baseline = getHeight() * 0.56f;
            canvas.save();
            canvas.clipRect(x, 0, x + width * reveal, getHeight());
            canvas.drawText(signature, x, baseline, textPaint);
            canvas.restore();

            if (reveal > 0.70f) {
                float tail = Math.min(1f, (reveal - 0.70f) / 0.30f);
                float end = x + width * tail;
                flourish.reset();
                flourish.moveTo(x + dp(3), baseline + dp(6));
                flourish.cubicTo(x + width * 0.18f, baseline + dp(22),
                        x + width * 0.60f, baseline + dp(16),
                        end, baseline + dp(9));
                canvas.drawPath(flourish, underlinePaint);
            }
        }
    }

    private void preloadStartupCatalog() {
        Map<String, Item> previous = new HashMap<>();
        for (Item item : items) previous.put(item.pkg, item);

        // Keep PackageManager refreshes independent from potentially longer DEX reads.
        startupCatalogTask = appListWorker.submit(() -> {
            List<Item> loaded = queryLauncherApps(previous);
            startupCatalogSnapshot = new ArrayList<>(loaded);
            return loaded;
        });

        // APK SDK classification starts during the branded intro. DEX files are read in
        // parallel so SDK labels appear progressively instead of waiting for a serial sweep.
        startupDexTask = workers.submit(() -> {
            List<Item> loaded;
            try {
                loaded = startupCatalogTask.get();
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception error) {
                lastRootDiagnostic = "APP CATALOG FAILED • " + error.getClass().getSimpleName();
                return;
            }
            classifyAppsInBackground(loaded);
        });
    }

    /**
     * Classifies APKs concurrently and publishes each completed app immediately. A selected
     * app can cancel its queued background DEX task and use the dedicated foreground worker.
     */
    private void classifyAppsInBackground(List<Item> snapshot) {
        if (snapshot == null || snapshot.isEmpty()) {
            publishSdkClassificationFinished();
            return;
        }

        ExecutorCompletionService<SdkScanResult> completedScans =
                new ExecutorCompletionService<>(sdkScanWorkers);
        Map<Future<SdkScanResult>, Item> owners = new HashMap<>();
        int pending = 0;
        int completed = 0;

        for (Item item : snapshot) {
            if (item == null) continue;
            if (item.scanComplete) {
                completed++;
                continue;
            }
            Future<SdkScanResult> task = completedScans.submit(() -> {
                List<String> providers;
                try {
                    providers = SdkScanner.scan(item.sourceDir, item.splitSourceDirs);
                } catch (RuntimeException error) {
                    providers = Collections.emptyList();
                }
                return new SdkScanResult(item, providers);
            });
            owners.put(task, item);
            activeSdkScanTasks.add(task);
            activeSdkScanByPackage.put(item.pkg, task);
            pending++;
        }

        if (pending == 0) {
            publishSdkClassificationFinished();
            return;
        }

        while (pending > 0) {
            if (Thread.currentThread().isInterrupted()) return;
            Future<SdkScanResult> finished;
            try {
                finished = completedScans.take();
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                return;
            }

            Item owner = owners.remove(finished);
            activeSdkScanTasks.remove(finished);
            if (owner != null) activeSdkScanByPackage.remove(owner.pkg, finished);

            SdkScanResult result;
            try {
                result = finished.get();
            } catch (java.util.concurrent.CancellationException error) {
                pending--;
                continue;
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                return;
            } catch (java.util.concurrent.ExecutionException error) {
                result = new SdkScanResult(owner, Collections.emptyList());
            }
            pending--;
            if (result.item == null) continue;

            Item item = result.item;
            List<String> providers = new ArrayList<>(result.providers);
            item.detectedProviders = providers;
            item.scanComplete = true;
            writeSdkScanCache(item.pkg, item.firstInstallTime, item.lastUpdateTime, providers);

            final int progress = ++completed;
            runOnUiThread(() -> {
                if (appScreenVisible && !isFinishing() && !isDestroyed()) {
                    Item current = findItem(item.pkg);
                    if (current != null && current.lastUpdateTime == item.lastUpdateTime) {
                        current.detectedProviders = new ArrayList<>(providers);
                        current.scanComplete = true;
                        applyTileVisual(item.pkg, selectedItem != null
                                && item.pkg.equals(selectedItem.pkg));
                        if (selectedItem != null && selectedItem.pkg.equals(item.pkg)) {
                            if (!selectedProviderManuallyChosen) {
                                selectedProvider = preferredProvider(current);
                            }
                            renderSelection();
                            if (Provider.ADJUST.equals(selectedProvider)) {
                                setScanStatus(ScanStatus.adjustResult(gaidValue));
                            } else {
                                setScanStatus(ScanStatus.SCANNING);
                            }
                        }
                    }
                    if (progress >= snapshot.size() && selectedItem == null) {
                        setScanStatus(ScanStatus.READY);
                    }
                    requestBackgroundPrewarm();
                } else if (rootGateVisible && gateStatus != null) {
                    gateStatus.setText("PREPARING APP INDEX  •  " + progress + "/" + snapshot.size());
                }
            });
        }

        publishSdkClassificationFinished();
    }

    private void publishSdkClassificationFinished() {
        runOnUiThread(() -> {
            if (appScreenVisible && !isFinishing() && !isDestroyed()) {
                if (selectedItem == null && scanStatus != null) setScanStatus(ScanStatus.READY);
                requestBackgroundPrewarm();
            } else if (rootGateVisible && gateStatus != null) {
                gateStatus.setText("APP INDEX READY");
            }
        });
    }

    private void cancelSdkScanForPackage(String packageName) {
        if (TextUtils.isEmpty(packageName)) return;
        Future<?> task = activeSdkScanByPackage.remove(packageName);
        if (task != null) {
            task.cancel(true);
            activeSdkScanTasks.remove(task);
        }
    }

    private void cancelActiveSdkScans() {
        List<Future<?>> pending = new ArrayList<>();
        synchronized (activeSdkScanTasks) {
            pending.addAll(activeSdkScanTasks);
            activeSdkScanTasks.clear();
        }
        for (Future<?> task : pending) task.cancel(true);
        activeSdkScanByPackage.clear();
    }

    private void prepareInitialCatalog(boolean withRoot) {
        if (startupPreparationRunning) return;
        startupPreparationRunning = true;
        if (gateCheckButton != null) {
            gateCheckButton.setEnabled(false);
            gateCheckButton.setText("PREPARING APPS…");
        }
        if (gateContinueButton != null) gateContinueButton.setVisibility(View.GONE);
        if (gateStatus != null) gateStatus.setText("LOADING APP LIST • ROOT READY");

        workers.execute(() -> {
            List<Item> prepared = startupCatalogSnapshot == null
                    ? null : new ArrayList<>(startupCatalogSnapshot);
            try {
                // App names and cached SDK labels are prepared during the intro. Do not wait
                // for every APK DEX scan, and never root-scan all packages before the UI opens.
                if (prepared == null || prepared.isEmpty()) {
                    Future<List<Item>> task = startupCatalogTask;
                    if (task != null) {
                        try {
                            task.get(450L, java.util.concurrent.TimeUnit.MILLISECONDS);
                        } catch (java.util.concurrent.TimeoutException ignored) {
                            // Keep the intro's APK scan running; it will progressively update the grid.
                        }
                        if (startupCatalogSnapshot != null) {
                            prepared = new ArrayList<>(startupCatalogSnapshot);
                        }
                    }
                }
                if (prepared == null || prepared.isEmpty()) {
                    prepared = queryLauncherApps(new HashMap<>());
                    startupCatalogSnapshot = new ArrayList<>(prepared);
                }
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
            } catch (Exception error) {
                lastRootDiagnostic = "APP CATALOG FAILED • " + error.getClass().getSimpleName();
            }

            final List<Item> result = prepared;
            runOnUiThread(() -> {
                startupPreparationRunning = false;
                if (isFinishing() || isDestroyed() || !rootGateVisible) return;
                if (result == null) {
                    if (gateStatus != null) gateStatus.setText("APP LIST FAILED • CHECK AGAIN");
                    if (gateCheckButton != null) {
                        gateCheckButton.setEnabled(true);
                        gateCheckButton.setText("RETRY");
                    }
                    if (gateContinueButton != null) gateContinueButton.setVisibility(View.VISIBLE);
                    return;
                }
                rootGateVisible = false;
                showMainScreen(result);
                // If the intro's classifier already completed, fill any uncached entries.
                // Otherwise it keeps running and updates tiles as each APK scan completes.
                Future<?> task = startupDexTask;
                if (task == null || task.isDone()) {
                    scanProvidersForAllApps(new ArrayList<>(result));
                }
            });
        });
    }

    private void classifyApps(List<Item> snapshot) throws InterruptedException {
        for (Item item : snapshot) {
            if (Thread.currentThread().isInterrupted()) throw new InterruptedException();
            if (item.scanComplete) continue;
            List<String> providers;
            try {
                providers = SdkScanner.scan(item.sourceDir, item.splitSourceDirs);
            } catch (RuntimeException error) {
                providers = Collections.emptyList();
            }
            item.detectedProviders = new ArrayList<>(providers);
            item.scanComplete = true;
            writeSdkScanCache(item.pkg, item.firstInstallTime, item.lastUpdateTime, providers);
        }
    }

    private void showRootGate() {
        rootGateVisible = true;
        appScreenVisible = false;
        stopRefreshingAnimation(true);
        View outgoing = host.getChildCount() > 1
                ? host.getChildAt(host.getChildCount() - 1) : null;
        if (host.getChildCount() > 2) host.removeViews(1, host.getChildCount() - 2);
        LinearLayout gate = new LinearLayout(this);
        gate.setOrientation(LinearLayout.VERTICAL);
        gate.setGravity(Gravity.CENTER);
        gate.setPadding(dp(28), dp(24) + rootSystemTopInset, dp(28), dp(24) + rootSystemBottomInset);
        host.addView(gate, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        LinearLayout royalBrand = createRoyalBrand(1.02f);
        LinearLayout.LayoutParams royalBrandLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        royalBrandLp.bottomMargin = dp(22);
        gate.addView(royalBrand, royalBrandLp);
        gateStatus = new TextView(this);
        gateStatus.setText("CHECKING ROOT ACCESS…");
        gateStatus.setTextColor(WHITE);
        gateStatus.setTextSize(12);
        gateStatus.setGravity(Gravity.CENTER);
        gateStatus.setPadding(dp(8), dp(12), dp(8), dp(18));
        gate.addView(gateStatus, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        gateCheckButton = gateButton("CHECK ROOT", true);
        gateCheckButton.setOnClickListener(v -> checkRootFromGate());
        gate.addView(gateCheckButton, gateButtonParams());
        gateContinueButton = gateButton("OPEN WITHOUT ROOT", false);
        gateContinueButton.setVisibility(View.GONE);
        gateContinueButton.setOnClickListener(v -> {
            state.edit().putBoolean(ROOT_VERIFIED, false).apply();
            prepareInitialCatalog(false);
        });
        LinearLayout.LayoutParams continueLp = gateButtonParams();
        continueLp.topMargin = dp(10);
        gate.addView(gateContinueButton, continueLp);
        TextView signature = new TextView(this);
        signature.setText("✦  @RenzoAura");
        signature.setTextColor(0xFFD4AF37);
        signature.setTextSize(10);
        signature.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams sigLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44));
        sigLp.topMargin = dp(28);
        gate.addView(signature, sigLp);
        animateCrossFade(outgoing, gate);
    }

    private TextView gateButton(String label, boolean primary) {
        TextView button = new TextView(this);
        button.setText(label);
        button.setTextColor(WHITE);
        button.setTextSize(11);
        button.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        button.setGravity(Gravity.CENTER);
        button.setBackground(glassDrawable(primary));
        button.setElevation(dp(3));
        button.setPadding(dp(16), 0, dp(16), 0);
        button.setClickable(true);
        button.setFocusable(true);
        return button;
    }

    private LinearLayout.LayoutParams gateButtonParams() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(48));
    }

    private void checkRootFromGate() {
        if (rootCheckInProgress || !rootGateVisible) return;
        rootCheckInProgress = true;
        if (gateCheckButton != null) {
            gateCheckButton.setEnabled(false);
            gateCheckButton.setText("CHECKING…");
        }
        if (gateStatus != null) gateStatus.setText("CHECKING ROOT ACCESS…");
        workers.execute(() -> {
            boolean hasRoot = RootAttributionScanner.checkRoot();
            runOnUiThread(() -> {
                rootCheckInProgress = false;
                if (!rootGateVisible || isFinishing() || isDestroyed()) return;
                if (hasRoot) {
                    state.edit().putBoolean(ROOT_VERIFIED, true).apply();
                    prepareInitialCatalog(true);
                } else {
                    state.edit().putBoolean(ROOT_VERIFIED, false).apply();
                    if (gateStatus != null) gateStatus.setText("ROOT NOT FOUND  •  ACCESS DENIED OR UNAVAILABLE");
                    if (gateCheckButton != null) {
                        gateCheckButton.setEnabled(true);
                        gateCheckButton.setText("CHECK AGAIN");
                    }
                    if (gateContinueButton != null) gateContinueButton.setVisibility(View.VISIBLE);
                }
            });
        });
    }

    private void showMainScreen() {
        showMainScreen(null);
    }

    private void showMainScreen(List<Item> preparedItems) {
        appScreenVisible = true;
        View outgoing = host.getChildCount() > 1
                ? host.getChildAt(host.getChildCount() - 1) : null;
        if (host.getChildCount() > 2) host.removeViews(1, host.getChildCount() - 2);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setSmoothScrollingEnabled(true);
        scroll.setBackgroundColor(Color.TRANSPARENT);
        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        // Reserve space for the fixed bottom signature so it never covers the app grid.
        page.setPadding(dp(9), dp(7) + rootSystemTopInset, dp(9), dp(70) + rootSystemBottomInset);
        page.setBackgroundColor(Color.TRANSPARENT);
        scroll.addView(page, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        host.addView(scroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        buildHeader();
        buildMetricCards();
        buildUpdateRow();
        buildSelectedInfo();
        buildAppNotOpenedBanner();
        buildSingularPanel();
        buildAppGrid();
        buildFooter();
        if (preparedItems == null) {
            refreshInstalledApps();
        } else {
            items.clear();
            items.addAll(preparedItems);
            appCount.setText(items.size() + " APPS");
            rebuildGrid();
            renderSelection();
            loadAppIconsInBackground(preparedItems);
            requestBackgroundPrewarm();
            if (scanStatus != null) setScanStatus(ScanStatus.READY);
        }
        if (state.getBoolean(ROOT_VERIFIED, false) && TextUtils.isEmpty(gaidValue)) {
            fetchGaidFromRoot();
        }
        animateCrossFade(outgoing, scroll);
    }

    private LinearLayout createRoyalBrand(float scale) {
        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.VERTICAL);
        brand.setGravity(Gravity.CENTER);
        brand.setPadding(0, dp(2), 0, dp(5));

        FrameLayout lockup = new FrameLayout(this);
        int lockupHeight = dp(78f * scale);
        TextView title = new TextView(this);
        title.setText("RENZO");
        title.setTextColor(0xFFFFF3C4);
        title.setTextSize(33f * scale);
        title.setTypeface(Typeface.create("serif", Typeface.BOLD));
        title.setLetterSpacing(0.17f);
        title.setGravity(Gravity.CENTER_HORIZONTAL | Gravity.BOTTOM);
        title.setPadding(0, 0, 0, dp(1f * scale));
        title.getPaint().setShader(new LinearGradient(0, 0, 0, lockupHeight,
                new int[]{0xFFFFF3C4, 0xFFF5D061, 0xFFD4AF37, 0xFF8A6314},
                new float[]{0f, 0.36f, 0.72f, 1f}, Shader.TileMode.CLAMP));
        title.getPaint().setStyle(Paint.Style.FILL_AND_STROKE);
        title.getPaint().setStrokeWidth(dp(0.25f));
        title.setShadowLayer(dp(5f * scale), 0, dp(2f * scale), 0x88633F0D);
        lockup.addView(title, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, lockupHeight));

        CrownMarkView crown = new CrownMarkView(this);
        FrameLayout.LayoutParams crownLp = new FrameLayout.LayoutParams(
                dp(76f * scale), dp(43f * scale), Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        crown.setTranslationY(dp(1f * scale));
        lockup.addView(crown, crownLp);
        brand.addView(lockup, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, lockupHeight));

        LinearLayout subtitleRow = new LinearLayout(this);
        subtitleRow.setOrientation(LinearLayout.HORIZONTAL);
        subtitleRow.setGravity(Gravity.CENTER);
        subtitleRow.setPadding(dp(28f * scale), 0, dp(28f * scale), 0);

        View leftLine = new View(this);
        leftLine.setBackground(new GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{0x00D4AF37, 0xFFD4AF37, 0xFFF5D061}));
        subtitleRow.addView(leftLine, new LinearLayout.LayoutParams(0, dp(1), 1f));

        TextView subtitle = new TextView(this);
        subtitle.setText("ID SCANNER");
        subtitle.setTextColor(0xFFF5D061);
        subtitle.setTextSize(9.2f * scale);
        subtitle.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        subtitle.setLetterSpacing(0.30f);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(22f * scale));
        subLp.leftMargin = dp(12f * scale);
        subLp.rightMargin = dp(12f * scale);
        subtitleRow.addView(subtitle, subLp);

        View rightLine = new View(this);
        rightLine.setBackground(new GradientDrawable(GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{0xFFF5D061, 0xFFD4AF37, 0x00D4AF37}));
        subtitleRow.addView(rightLine, new LinearLayout.LayoutParams(0, dp(1), 1f));
        brand.addView(subtitleRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(22f * scale)));
        return brand;
    }

    private void buildHeader() {
        LinearLayout brand = createRoyalBrand(0.88f);
        LinearLayout.LayoutParams brandLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        brandLp.bottomMargin = dp(2);
        page.addView(brand, brandLp);
    }

    private void buildMetricCards() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);

        metricsRow = new LinearLayout(this);
        metricsRow.setOrientation(LinearLayout.HORIZONTAL);
        metricsRow.setGravity(Gravity.CENTER_VERTICAL);
        metricsRow.setPadding(0, dp(5), 0, dp(4));

        gaidCard = createMetricCard("◉  01 GAID", "READING DEVICE ID", v -> copyGaid());
        providerCard = createMetricCard("◇  02 APPS ID", "SELECT AN APP", v -> copyProviderId());
        fullExportCard = createMetricCard("⇧  FULL EXPORT", "SELECT AN APP", v -> copyFullExport());
        addMetric(metricsRow, gaidCard, 0);
        addMetric(metricsRow, providerCard, 1);
        addMetric(metricsRow, fullExportCard, 2);
        container.addView(metricsRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        adjustGaidCard = createMetricCard("GAID  •  ADVERTISING ID", "READING DEVICE ID", v -> copyGaid());
        adjustGaidCard.root.setVisibility(View.GONE);
        LinearLayout.LayoutParams adjustLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(78));
        adjustLp.topMargin = dp(5);
        container.addView(adjustGaidCard.root, adjustLp);
        page.addView(container);
    }

    private MetricCard createMetricCard(String headingText, String valueText,
                                        View.OnClickListener listener) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER_VERTICAL);
        box.setPadding(dp(7), dp(8), dp(6), dp(7));
        box.setBackground(glassDrawable(false));
        box.setElevation(dp(3));
        box.setClickable(true);
        box.setFocusable(true);
        box.setOnClickListener(listener);
        attachTactileFeedback(box);
        TextView heading = new TextView(this);
        heading.setText(headingText);
        heading.setTextColor(0xFFE5C158);
        heading.setTextSize(10.5f);
        heading.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        heading.setSingleLine(true);
        heading.setEllipsize(TextUtils.TruncateAt.END);
        box.addView(heading, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        TextView value = new TextView(this);
        value.setText(valueText);
        value.setTextColor(0xFFFFF3C4);
        value.setTextSize(11.5f);
        value.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        value.setMaxLines(2);
        value.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        value.setPadding(0, dp(5), 0, 0);
        box.addView(value, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return new MetricCard(box, heading, value);
    }

    private void addMetric(LinearLayout row, MetricCard card, int index) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(86), 1f);
        if (index > 0) lp.leftMargin = dp(5);
        row.addView(card.root, lp);
    }

    private void buildUpdateRow() {
        statusPanel = new LinearLayout(this);
        statusPanel.setOrientation(LinearLayout.HORIZONTAL);
        statusPanel.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        statusPanel.setGravity(Gravity.CENTER);
        statusPanel.setPadding(dp(12), dp(3), dp(12), dp(3));
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(42));
        statusLp.topMargin = dp(5);
        statusLp.bottomMargin = dp(4);

        // One wrap-content row keeps the checkmark and the complete signature centered as a unit.
        LinearLayout statusContent = new LinearLayout(this);
        statusContent.setOrientation(LinearLayout.HORIZONTAL);
        statusContent.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        statusContent.setGravity(Gravity.CENTER);
        statusContent.setBaselineAligned(false);
        statusContent.setClipChildren(false);
        statusContent.setClipToPadding(false);
        statusPanel.addView(statusContent, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT));

        scanStatusIcon = new TextView(this);
        scanStatusIcon.setText("✓");
        scanStatusIcon.setTextSize(13f);
        scanStatusIcon.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        scanStatusIcon.setGravity(Gravity.CENTER);
        scanStatusIcon.setTextAlignment(View.TEXT_ALIGNMENT_CENTER);
        scanStatusIcon.setTextDirection(View.TEXT_DIRECTION_LTR);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT);
        iconLp.setMarginEnd(dp(6));
        statusContent.addView(scanStatusIcon, iconLp);

        scanStatus = new TextView(this);
        scanStatus.setTextSize(10.5f);
        scanStatus.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
        scanStatus.setGravity(Gravity.CENTER);
        scanStatus.setTextAlignment(View.TEXT_ALIGNMENT_CENTER);
        scanStatus.setTextDirection(View.TEXT_DIRECTION_LTR);
        scanStatus.setMaxLines(1);
        scanStatus.setEllipsize(TextUtils.TruncateAt.END);
        statusContent.addView(scanStatus, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT));

        statusDivider = new TextView(this);
        statusDivider.setText("|");
        statusDivider.setTextColor(Color.argb(89, 245, 208, 97));
        statusDivider.setTextSize(10.5f);
        statusDivider.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        statusDivider.setGravity(Gravity.CENTER);
        statusDivider.setTextAlignment(View.TEXT_ALIGNMENT_CENTER);
        statusDivider.setVisibility(View.GONE);
        LinearLayout.LayoutParams dividerLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT);
        dividerLp.setMarginStart(dp(7));
        dividerLp.setMarginEnd(dp(7));
        statusContent.addView(statusDivider, dividerLp);

        statusBrand = new TextView(this);
        statusBrand.setText("RENZORETO");
        statusBrand.setTextColor(0xFFF5D061);
        statusBrand.setTextSize(10.5f);
        statusBrand.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        statusBrand.setLetterSpacing(0.10f);
        statusBrand.setGravity(Gravity.CENTER);
        statusBrand.setTextAlignment(View.TEXT_ALIGNMENT_CENTER);
        statusBrand.setSingleLine(true);
        statusBrand.setVisibility(View.GONE);
        statusContent.addView(statusBrand, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT));
        page.addView(statusPanel, statusLp);
        setScanStatus(ScanStatus.READY);

        LinearLayout row = new LinearLayout(this);
        row.setLayoutDirection(View.LAYOUT_DIRECTION_LTR);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(2), 0, dp(3));
        checkRootButton = new TextView(this);
        boolean rootVerified = state.getBoolean(ROOT_VERIFIED, false);
        checkRootButton.setText(rootVerified ? "RECHECK ROOT" : "CHECK AGAIN");
        checkRootButton.setVisibility(rootVerified ? View.GONE : View.VISIBLE);
        checkRootButton.setTextColor(WHITE);
        checkRootButton.setTextSize(10);
        checkRootButton.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        checkRootButton.setGravity(Gravity.CENTER);
        checkRootButton.setPadding(dp(8), 0, dp(8), 0);
        checkRootButton.setBackground(glassDrawable(true));
        checkRootButton.setElevation(dp(3));
        checkRootButton.setClickable(true);
        checkRootButton.setFocusable(true);
        checkRootButton.setOnClickListener(v -> checkRootAccess());
        LinearLayout.LayoutParams rootLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(38));
        rootLp.rightMargin = dp(5);
        row.addView(checkRootButton, rootLp);
        updateAppsButton = new TextView(this);
        updateAppsButton.setText("⟳  UPDATE APPS");
        updateAppsButton.setTextColor(WHITE);
        updateAppsButton.setTextSize(10);
        updateAppsButton.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        updateAppsButton.setGravity(Gravity.CENTER);
        updateAppsButton.setPadding(dp(9), 0, dp(9), 0);
        updateAppsButton.setBackground(glassDrawable(true));
        updateAppsButton.setElevation(dp(3));
        updateAppsButton.setClickable(true);
        updateAppsButton.setFocusable(true);
        updateAppsButton.setOnClickListener(v -> refreshInstalledApps());
        View rowSpacer = new View(this);
        row.addView(rowSpacer, new LinearLayout.LayoutParams(0, 1, 1f));
        appCount = new TextView(this);
        appCount.setTextColor(0xFFD4AF37);
        appCount.setTextSize(8.5f);
        appCount.setTypeface(Typeface.create("sans-serif-medium", Typeface.BOLD));
        appCount.setGravity(Gravity.CENTER);
        appCount.setPadding(dp(10), 0, dp(10), 0);
        appCount.setMinWidth(dp(58));
        GradientDrawable countBadge = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF292111, 0xFF151318, 0xFF19160F});
        countBadge.setCornerRadius(dp(14));
        countBadge.setStroke(dp(1), 0x806F5B2D);
        appCount.setBackground(countBadge);
        LinearLayout.LayoutParams countLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(25));
        countLp.setMarginEnd(dp(14));
        row.addView(appCount, countLp);
        row.addView(updateAppsButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(38)));
        page.addView(row);
    }

    private boolean hasValidDisplayedProviderId() {
        if (selectedItem == null || selectedProvider == null || store == null) return false;

        if (Provider.ADJUST.equals(selectedProvider)) {
            if (adjustGaidCard == null || adjustGaidCard.value == null) return false;
            String displayed = adjustGaidCard.value.getText().toString().trim();
            return SingularValueValidator.isValidGaid(displayed);
        }

        if (providerCard == null || providerCard.value == null) return false;
        String displayed = providerCard.value.getText().toString().trim();
        if (TextUtils.isEmpty(displayed)) return false;
        String storedRecord = store.get(selectedItem.pkg, selectedProvider);

        if (Provider.APPSFLYER.equals(selectedProvider)) {
            String storedId = SelectionExport.appsFlyerId(storedRecord);
            return !TextUtils.isEmpty(storedId) && storedId.equals(displayed);
        }
        if (Provider.SINGULAR.equals(selectedProvider)) {
            String storedSdid = SelectionExport.singularSdid(storedRecord);
            return !TextUtils.isEmpty(storedSdid) && storedSdid.equals(displayed)
                    && SingularValueValidator.isValidIdentifier(displayed);
        }
        return false;
    }

    private void setScanStatus(String value) {
        if (scanStatus == null || statusPanel == null || scanStatusIcon == null) return;
        String status = ScanStatus.normalize(value, isScanning, hasValidDisplayedProviderId());
        boolean completed = ScanStatus.COMPLETED.equals(status);
        int background;
        int border;
        int foreground;
        String icon;
        if (completed) {
            background = 0xFF171309;
            border = 0xFFD4AF37;
            foreground = 0xFFFFE19A;
            icon = "✓";
        } else if (ScanStatus.APP_NOT_OPENED.equals(status)) {
            background = 0xFF171309;
            border = 0xFFD4AF37;
            foreground = 0xFFFFD86B;
            icon = "!";
        } else if (ScanStatus.FAILED.equals(status)) {
            background = 0xFF21160C;
            border = 0xFF8A6314;
            foreground = 0xFFF5D061;
            icon = "!";
        } else if (ScanStatus.SCANNING.equals(status)) {
            background = 0xFF171108;
            border = 0xFFD4AF37;
            foreground = 0xFFF5D061;
            icon = "◌";
        } else {
            background = 0xFF0C0B08;
            border = 0xFF3D2C0A;
            foreground = MUTED;
            icon = "◆";
        }

        if (completed) {
            // A fine gold gradient frame surrounds the dark royal-to-emerald interior.
            GradientDrawable goldFrame = new GradientDrawable(
                    GradientDrawable.Orientation.LEFT_RIGHT,
                    new int[]{0x80D4AF37, 0xC8D4AF37, 0x80D4AF37});
            goldFrame.setCornerRadius(dp(14));
            GradientDrawable luxuryFill = new GradientDrawable(
                    GradientDrawable.Orientation.LEFT_RIGHT,
                    new int[]{0xFF0C0B08, 0xFF171309, 0xFF0C0B08});
            luxuryFill.setCornerRadius(dp(13));
            android.graphics.drawable.LayerDrawable luxuryBanner =
                    new android.graphics.drawable.LayerDrawable(
                            new android.graphics.drawable.Drawable[]{goldFrame, luxuryFill});
            luxuryBanner.setLayerInset(1, dp(1), dp(1), dp(1), dp(1));
            statusPanel.setBackground(luxuryBanner);
        } else {
            GradientDrawable banner = new GradientDrawable();
            banner.setColor(background);
            banner.setCornerRadius(dp(14));
            banner.setStroke(dp(1), border);
            statusPanel.setBackground(banner);
        }

        scanStatusIcon.setText(icon);
        scanStatusIcon.setTextColor(foreground);
        scanStatusIcon.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));

        if (completed) {
            // Distinct TextViews provide exact word colors and brand-only letter spacing.
            scanStatus.setText("VERIFIED");
            scanStatus.setTextColor(0xFFFFE19A);
            scanStatus.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
            scanStatus.setLetterSpacing(0.04f);
            scanStatusIcon.setTextColor(0xFFFFE19A);
            statusDivider.setTextColor(Color.argb(89, 245, 208, 97));
            statusDivider.setVisibility(View.VISIBLE);
            statusBrand.setVisibility(View.VISIBLE);
            statusBrand.setTextColor(0xFFF5D061);
            statusBrand.setLetterSpacing(0.10f);
        } else {
            scanStatus.setText(status);
            scanStatus.setTextColor(foreground);
            scanStatus.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            scanStatus.setLetterSpacing(0.06f);
            statusDivider.setVisibility(View.GONE);
            statusBrand.setVisibility(View.GONE);
        }
        scanStatus.setTextDirection(View.TEXT_DIRECTION_LTR);
        scanStatus.setGravity(Gravity.CENTER);

        statusPanel.animate().cancel();
        if (completed) {
            // Fade + restrained lift/scale: exactly 250ms after the selected data is rendered.
            statusPanel.setAlpha(0f);
            statusPanel.setTranslationY(dp(3));
            statusPanel.setScaleX(0.985f);
            statusPanel.setScaleY(0.985f);
            statusPanel.animate()
                    .alpha(1f)
                    .translationY(0f)
                    .scaleX(1f)
                    .scaleY(1f)
                    .setDuration(250L)
                    .setInterpolator(new android.view.animation.DecelerateInterpolator())
                    .start();
        } else {
            statusPanel.setAlpha(1f);
            statusPanel.setTranslationY(0f);
            statusPanel.setScaleX(1f);
            statusPanel.setScaleY(1f);
        }
    }

    private void buildSelectedInfo() {
        LinearLayout selectedRow = new LinearLayout(this);
        selectedRow.setOrientation(LinearLayout.HORIZONTAL);
        selectedRow.setGravity(Gravity.CENTER_VERTICAL);

        selectedAppText = new TextView(this);
        selectedAppText.setText("TAP AN APP TO VIEW ITS ATTRIBUTION ID");
        selectedAppText.setTextColor(MUTED);
        selectedAppText.setTextSize(11.5f);
        selectedAppText.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        selectedAppText.setGravity(Gravity.CENTER_VERTICAL);
        selectedAppText.setSingleLine(true);
        selectedAppText.setEllipsize(TextUtils.TruncateAt.END);
        selectedAppText.setPadding(dp(9), dp(2), dp(9), dp(2));
        selectedAppText.setBackground(glassDrawable(false));
        selectedAppText.setOnClickListener(v -> cycleSelectedProviderFromTitle());
        selectedRow.addView(selectedAppText, new LinearLayout.LayoutParams(
                0, dp(36), 1f));

        TextView searchButton = new TextView(this);
        searchButton.setText("⌕");
        searchButton.setTextColor(0xFFF5D061);
        searchButton.setTextSize(23f);
        searchButton.setTypeface(Typeface.create("sans-serif", Typeface.NORMAL));
        searchButton.setGravity(Gravity.CENTER);
        searchButton.setContentDescription("Search installed apps");
        searchButton.setBackground(glassDrawable(true));
        searchButton.setClickable(true);
        searchButton.setFocusable(true);
        searchButton.setOnClickListener(v -> showAppSearchDialog());
        LinearLayout.LayoutParams searchLp = new LinearLayout.LayoutParams(dp(42), dp(36));
        searchLp.leftMargin = dp(6);
        selectedRow.addView(searchButton, searchLp);
        page.addView(selectedRow);
        providerSelectorRow = new LinearLayout(this);
        providerSelectorRow.setOrientation(LinearLayout.HORIZONTAL);
        providerSelectorRow.setGravity(Gravity.CENTER);
        providerSelectorRow.setVisibility(View.GONE);
        providerSelectorRow.setPadding(0, dp(4), 0, dp(2));
        page.addView(providerSelectorRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        secondaryProviderRow = new LinearLayout(this);
        secondaryProviderRow.setOrientation(LinearLayout.HORIZONTAL);
        secondaryProviderRow.setGravity(Gravity.CENTER_VERTICAL);
        secondaryProviderRow.setPadding(0, dp(2), 0, dp(3));
        secondaryProviderRow.setVisibility(View.GONE);
        page.addView(secondaryProviderRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    private void buildAppNotOpenedBanner() {
        appNotOpenedBanner = new FrameLayout(this);
        GradientDrawable outer = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{0xFF2A200B, 0xFF100E09, 0xFF211907});
        outer.setCornerRadius(dp(13));
        outer.setStroke(dp(1), 0xFFD4AF37);
        GradientDrawable inner = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{0xFF171309, 0xFF100E09, 0xFF171309});
        inner.setCornerRadius(dp(11));
        inner.setStroke(dp(1), 0x665C481E);
        android.graphics.drawable.LayerDrawable capsule =
                new android.graphics.drawable.LayerDrawable(new Drawable[]{outer, inner});
        capsule.setLayerInset(1, dp(2), dp(2), dp(2), dp(2));
        appNotOpenedBanner.setBackground(capsule);
        appNotOpenedBanner.setClipToOutline(true);

        ImageView watermark = new ImageView(this);
        watermark.setImageResource(R.drawable.ic_renzo_alert_gold);
        watermark.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        watermark.setAlpha(0.075f);
        FrameLayout.LayoutParams watermarkLp = new FrameLayout.LayoutParams(
                dp(58), dp(58), Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        watermarkLp.rightMargin = dp(15);
        appNotOpenedBanner.addView(watermark, watermarkLp);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.HORIZONTAL);
        content.setGravity(Gravity.CENTER);
        content.setPadding(dp(14), 0, dp(14), 0);
        appNotOpenedIcon = new ImageView(this);
        appNotOpenedIcon.setImageResource(R.drawable.ic_renzo_alert_gold);
        appNotOpenedIcon.setScaleType(ImageView.ScaleType.CENTER_INSIDE);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(22), dp(22));
        iconLp.rightMargin = dp(9);
        content.addView(appNotOpenedIcon, iconLp);

        TextView message = new TextView(this);
        message.setText("افتح اللعبه الاول يا اهبل");
        message.setTextColor(0xFFFFF2C2);
        message.setTextSize(14f);
        message.setTypeface(Typeface.create("sans-serif", Typeface.BOLD));
        message.setShadowLayer(dp(1.4f), 0f, dp(1f), 0x99D4AF37);
        message.setGravity(Gravity.CENTER);
        message.setSingleLine(true);
        content.addView(message, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.MATCH_PARENT));
        appNotOpenedBanner.addView(content, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT,
                Gravity.CENTER));
        appNotOpenedBanner.setVisibility(View.GONE);
        appNotOpenedBanner.setAlpha(1f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(46));
        lp.topMargin = dp(5);
        lp.bottomMargin = dp(3);
        page.addView(appNotOpenedBanner, lp);
    }

    private void startAppNotOpenedIconPulse() {
        if (appNotOpenedIcon == null) return;
        stopAppNotOpenedIconPulse();
        appNotOpenedIconPulse = ValueAnimator.ofFloat(1f, 1.12f, 1f);
        appNotOpenedIconPulse.setDuration(900L);
        appNotOpenedIconPulse.setRepeatCount(ValueAnimator.INFINITE);
        appNotOpenedIconPulse.setInterpolator(FAST_OUT_SLOW_IN);
        appNotOpenedIconPulse.addUpdateListener(animation -> {
            if (appNotOpenedIcon == null) return;
            float scale = (Float) animation.getAnimatedValue();
            appNotOpenedIcon.setScaleX(scale);
            appNotOpenedIcon.setScaleY(scale);
            appNotOpenedIcon.setAlpha(0.80f + (scale - 1f) * 1.5f);
        });
        appNotOpenedIconPulse.start();
    }

    private void stopAppNotOpenedIconPulse() {
        if (appNotOpenedIconPulse != null) {
            appNotOpenedIconPulse.cancel();
            appNotOpenedIconPulse = null;
        }
        if (appNotOpenedIcon != null) {
            appNotOpenedIcon.setScaleX(1f);
            appNotOpenedIcon.setScaleY(1f);
            appNotOpenedIcon.setAlpha(1f);
        }
    }

    private void showAppNotOpenedBanner() {
        if (appNotOpenedBanner == null) return;
        if (hideAppNotOpenedBanner != null) {
            refreshHandler.removeCallbacks(hideAppNotOpenedBanner);
            hideAppNotOpenedBanner = null;
        }
        appNotOpenedBanner.animate().cancel();
        appNotOpenedBanner.setVisibility(View.VISIBLE);
        appNotOpenedBanner.setAlpha(0f);
        appNotOpenedBanner.setTranslationY(dp(5));
        startAppNotOpenedIconPulse();
        appNotOpenedBanner.animate().alpha(1f).translationY(0f).setDuration(260L)
                .setInterpolator(FAST_OUT_SLOW_IN).start();
        hideAppNotOpenedBanner = () -> {
            if (appNotOpenedBanner == null || appNotOpenedBanner.getVisibility() != View.VISIBLE) return;
            appNotOpenedBanner.animate().cancel();
            stopAppNotOpenedIconPulse();
            appNotOpenedBanner.animate().alpha(0f).translationY(-dp(4)).setDuration(250L)
                    .setInterpolator(FAST_OUT_SLOW_IN)
                    .withEndAction(() -> {
                        if (appNotOpenedBanner != null) {
                            appNotOpenedBanner.setVisibility(View.GONE);
                            appNotOpenedBanner.setAlpha(1f);
                            appNotOpenedBanner.setTranslationY(0f);
                        }
                    }).start();
            hideAppNotOpenedBanner = null;
        };
        refreshHandler.postDelayed(hideAppNotOpenedBanner, 3250L);
    }

    private void hideAppNotOpenedBannerNow() {
        if (hideAppNotOpenedBanner != null) {
            refreshHandler.removeCallbacks(hideAppNotOpenedBanner);
            hideAppNotOpenedBanner = null;
        }
        stopAppNotOpenedIconPulse();
        if (appNotOpenedBanner != null) {
            appNotOpenedBanner.animate().cancel();
            appNotOpenedBanner.setAlpha(1f);
            appNotOpenedBanner.setTranslationY(0f);
            appNotOpenedBanner.setVisibility(View.GONE);
        }
    }

    private void showAppSearchDialog() {
        EditText query = new EditText(this);
        query.setSingleLine(true);
        query.setText(appSearchQuery);
        query.setHint("App name or package");
        query.setTextColor(0xFFFFF3C4);
        query.setHintTextColor(0xFF8A6314);
        query.setTextSize(14f);
        query.setInputType(InputType.TYPE_CLASS_TEXT);
        query.setSelectAllOnFocus(true);
        query.setPadding(dp(12), dp(9), dp(12), dp(9));
        query.setBackground(rounded(0xFF0C0B08, 0xFF8A6314, dp(12)));

        LinearLayout dialogBody = new LinearLayout(this);
        dialogBody.setOrientation(LinearLayout.VERTICAL);
        dialogBody.setPadding(dp(22), dp(8), dp(22), dp(4));
        dialogBody.addView(query, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle("FIND AN APP")
                .setView(dialogBody)
                .setPositiveButton("FILTER", (d, which) -> {
                    appSearchQuery = query.getText() == null
                            ? "" : query.getText().toString().trim();
                    rebuildGrid();
                    if (!appSearchQuery.isEmpty() && appGrid.getChildCount() == 0) {
                        Toast.makeText(this, "NO MATCHING APPS", Toast.LENGTH_SHORT).show();
                    }
                })
                .setNeutralButton("SHOW ALL", (d, which) -> {
                    appSearchQuery = "";
                    rebuildGrid();
                })
                .setNegativeButton("CANCEL", null)
                .create();

        dialog.setOnShowListener(ignored -> {
            if (dialog.getWindow() != null) {
                dialog.getWindow().setBackgroundDrawable(
                        rounded(0xFF0C0B08, 0xFF8A6314, dp(18)));
            }
            dialog.getButton(AlertDialog.BUTTON_POSITIVE).setTextColor(0xFFF5D061);
            dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setTextColor(0xFFD4AF37);
            dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setTextColor(0xFFB5A06E);
        });
        dialog.show();
    }

        private void buildSingularPanel() {
        singularPanel = new LinearLayout(this);
        singularPanel.setOrientation(LinearLayout.HORIZONTAL);
        singularPanel.setVisibility(View.GONE);
        singularPanel.setPadding(0, dp(4), 0, dp(3));
        singularInstallValue = addSingularCopyCard(
                singularPanel, "▣  INSTALL ID", "TAP TO EXTRACT INSTALL ID", true);
        singularSdidValue = addSingularCopyCard(singularPanel, "◉  SDID", "NOT FOUND", false);
        page.addView(singularPanel);
    }

    private void animateInstallIdCardTap(View card) {
        if (card == null) return;
        card.animate().cancel();
        card.setScaleX(1f);
        card.setScaleY(1f);
        card.animate().scaleX(0.975f).scaleY(0.975f).setDuration(90L)
                .setInterpolator(FAST_OUT_SLOW_IN)
                .withEndAction(() -> card.animate().scaleX(1f).scaleY(1f)
                        .setDuration(170L).setInterpolator(FAST_OUT_SLOW_IN).start())
                .start();
    }

    private TextView addSingularCopyCard(LinearLayout row, String title, String initial,
                                         boolean installId) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(8), dp(6), dp(8), dp(6));
        box.setGravity(Gravity.CENTER_VERTICAL);
        box.setBackground(glassDrawable(false));
        box.setElevation(dp(2));
        box.setClickable(true);
        box.setFocusable(true);
        box.setOnClickListener(v -> {
            if (installId) {
                if (TextUtils.isEmpty(selectedSingularInstallId)) {
                    animateInstallIdCardTap(box);
                    scanInstallId();
                } else {
                    copyValue("Install ID", selectedSingularInstallId,
                            "Singular Install ID not found in this app's local data");
                }
            } else {
                copyValue("SDID", selectedSingularSdid,
                        "Singular SDID not found in this app's local data");
            }
        });
        attachTactileFeedback(box);
        TextView label = new TextView(this);
        label.setText(title);
        label.setTextColor(0xFFE5C158);
        label.setTextSize(10.5f);
        label.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        box.addView(label);
        TextView value = new TextView(this);
        value.setText(initial);
        value.setTextColor(0xFFF8FAFC);
        value.setTextSize(11.5f);
        value.setMaxLines(2);
        value.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        value.setPadding(0, dp(4), 0, 0);
        box.addView(value);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(57), 1f);
        if (row.getChildCount() > 0) lp.leftMargin = dp(5);
        row.addView(box, lp);
        return value;
    }

    private void buildAppGrid() {
        appGrid = new GridLayout(this);
        appGrid.setColumnCount(4);
        appGrid.setAlignmentMode(GridLayout.ALIGN_BOUNDS);
        appGrid.setUseDefaultMargins(false);
        page.addView(appGrid, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    private void buildFooter() {
        LinearLayout footer = new LinearLayout(this);
        footer.setOrientation(LinearLayout.HORIZONTAL);
        footer.setGravity(Gravity.CENTER);
        footer.setPadding(dp(17), dp(6), dp(20), dp(6));
        footer.setBackground(glassDrawable(true));
        footer.setElevation(dp(12));

        TelegramLogoView telegramLogo = new TelegramLogoView(this);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(27), dp(27));
        logoLp.rightMargin = dp(10);
        footer.addView(telegramLogo, logoLp);

        LinearLayout identity = new LinearLayout(this);
        identity.setOrientation(LinearLayout.VERTICAL);
        identity.setGravity(Gravity.CENTER_VERTICAL);

        TextView label = new TextView(this);
        label.setText("TELEGRAM");
        label.setTextColor(0xFFE0BD4F);
        label.setTextSize(7.5f);
        label.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        label.setLetterSpacing(0.2f);
        identity.addView(label);

        TextView handle = new TextView(this);
        handle.setText("@RenzoAura");
        handle.setTextColor(0xFFFFF3C4);
        handle.setTextSize(12.5f);
        handle.setTypeface(Typeface.create("sans-serif-bold", Typeface.NORMAL));
        handle.setLetterSpacing(0.035f);
        handle.setShadowLayer(dp(5), 0, 0, 0x443F351D);
        identity.addView(handle);
        footer.addView(identity);

        FrameLayout.LayoutParams footerParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(48),
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        footerParams.bottomMargin = dp(7) + rootSystemBottomInset;
        host.addView(footer, footerParams);
    }

    /** Small Telegram paper-plane mark, drawn locally without image assets or dependencies. */
    private final class TelegramLogoView extends View {
        private final Paint circle = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint plane = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path planePath = new Path();

        TelegramLogoView(Context context) {
            super(context);
            circle.setColor(0xFFE0BD4F);
            circle.setStyle(Paint.Style.FILL);
            plane.setColor(0xFF050507);
            plane.setStyle(Paint.Style.FILL);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float cx = getWidth() / 2f;
            float cy = getHeight() / 2f;
            float radius = Math.min(cx, cy) * 0.94f;
            canvas.drawCircle(cx, cy, radius, circle);

            planePath.reset();
            planePath.moveTo(cx - radius * 0.62f, cy - radius * 0.06f);
            planePath.lineTo(cx + radius * 0.66f, cy - radius * 0.57f);
            planePath.lineTo(cx + radius * 0.28f, cy + radius * 0.62f);
            planePath.lineTo(cx - radius * 0.02f, cy + radius * 0.20f);
            planePath.lineTo(cx - radius * 0.30f, cy + radius * 0.43f);
            planePath.lineTo(cx - radius * 0.23f, cy + radius * 0.06f);
            planePath.close();
            canvas.drawPath(planePath, plane);

            // Inner fold gives the paper-plane mark a sharper, recognizable silhouette.
            planePath.reset();
            planePath.moveTo(cx - radius * 0.23f, cy + radius * 0.06f);
            planePath.lineTo(cx + radius * 0.40f, cy - radius * 0.35f);
            planePath.lineTo(cx - radius * 0.02f, cy + radius * 0.20f);
            planePath.close();
            plane.setColor(0xFF6B5422);
            canvas.drawPath(planePath, plane);
        }
    }

    private void resetLegacySdkClassificationCacheIfNeeded() {
        if (state.getInt(SDK_CLASSIFICATION_CACHE_VERSION_KEY, 0)
                >= SDK_CLASSIFICATION_CACHE_VERSION) return;

        android.content.SharedPreferences.Editor editor = state.edit();
        for (String key : state.getAll().keySet()) {
            if (key.startsWith("sdk_scan::")
                    || key.startsWith("sdk_scan_v2::")
                    || key.startsWith("sdk_scan_v3::")
                    || key.startsWith("sdk_scan_v4::")
                    || key.startsWith("sdk_scan_v5::")
                    || key.startsWith("primary_provider::")) {
                editor.remove(key);
            }
        }
        editor.putInt(SDK_CLASSIFICATION_CACHE_VERSION_KEY,
                SDK_CLASSIFICATION_CACHE_VERSION).apply();
    }

    private void fetchGaid() {
        workers.execute(() -> {
            String id = null;
            try {
                com.google.android.gms.ads.identifier.AdvertisingIdClient.Info info =
                        com.google.android.gms.ads.identifier.AdvertisingIdClient
                                .getAdvertisingIdInfo(getApplicationContext());
                String fetched = info == null ? null : info.getId();
                if (SingularValueValidator.isValidGaid(fetched)) {
                    id = fetched;
                }
            } catch (Exception ignored) {
                // Google Play services may be missing or the user may have disabled the ad ID.
            }
            final String result = id;
            // Retain the value even while the intro/root gate is still visible.
            // The main screen will render it immediately when the user reaches Adjust.
            if (!TextUtils.isEmpty(result)) gaidValue = result;
            runOnUiThread(() -> {
                if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                // A failed Play Services read must not erase a GAID already recovered via Root.
                if (!TextUtils.isEmpty(result)) gaidValue = result;
                setTextWithFade(gaidCard.value, gaidValue == null ? "NOT AVAILABLE" : gaidValue);
                gaidCard.value.setTextColor(gaidValue == null ? MUTED : 0xFFD4AF37);
                renderSelection();
                updateTileVisuals();
                if (selectedItem != null && Provider.ADJUST.equals(selectedProvider)) {
                    setScanStatus(ScanStatus.adjustResult(gaidValue));
                }
            });
        });
    }

    private void refreshInstalledApps() {
        if (!appScreenVisible) return;
        if (appListRefreshRunning) {
            // Coalesce rapid taps; the button itself stays enabled and never waits for APK scans.
            appListRefreshQueued = true;
            return;
        }

        appListRefreshRunning = true;
        if (updateAppsButton != null) {
            updateAppsButton.setEnabled(true);
            updateAppsButton.setAlpha(1f);
        }

        // Preserve the current selection by package name. No scan generation, identifier,
        // card, provider, root-prewarm or selected-session state is touched by this action.
        final String selectedPackage = selectedItem == null ? null : selectedItem.pkg;
        Map<String, Item> previous = new HashMap<>();
        for (Item item : items) previous.put(item.pkg, item);

        try {
            appListWorker.execute(() -> {
                List<Item> loaded;
                try {
                    loaded = queryLauncherAppsForRefresh(previous);
                } catch (RuntimeException error) {
                    loaded = null;
                }
                final List<Item> result = loaded;
                runOnUiThread(() -> {
                    appListRefreshRunning = false;
                    if (!appScreenVisible || isFinishing() || isDestroyed()) {
                        appListRefreshQueued = false;
                        return;
                    }

                    if (result != null) {
                        items.clear();
                        items.addAll(result);

                        // Retain the selected app even if it was uninstalled; if it remains
                        // installed, refresh only its package metadata without clearing IDs.
                        if (!TextUtils.isEmpty(selectedPackage)) {
                            Item refreshedSelection = findItem(selectedPackage);
                            if (refreshedSelection != null) selectedItem = refreshedSelection;
                        }

                        appCount.setText(items.size() + " APPS");
                        rebuildGrid();

                        // New/updated APKs are classified independently. This path only updates
                        // their grid labels and never invokes root scanning or pre-warming.
                        classifyRefreshedAppsForGrid(result, previous);
                    }

                    if (updateAppsButton != null) {
                        updateAppsButton.setEnabled(true);
                        updateAppsButton.setAlpha(1f);
                        updateAppsButton.setText("⟳  UPDATE APPS");
                    }

                    if (appListRefreshQueued) {
                        appListRefreshQueued = false;
                        refreshInstalledApps();
                    }
                });
                if (result != null) {
                    // Icon decoding stays off both the UI thread and the serialized package-list worker.
                    workers.execute(() -> loadAppIconsInBackground(result));
                }
            });
        } catch (RuntimeException error) {
            appListRefreshRunning = false;
            if (updateAppsButton != null) {
                updateAppsButton.setEnabled(true);
                updateAppsButton.setAlpha(1f);
                updateAppsButton.setText("⟳  UPDATE APPS");
            }
        }
    }

    /**
     * APK-only provider classification for newly installed or updated launcher apps.
     * Deliberately does not share the all-app startup classifier because that classifier
     * also schedules root pre-warming and can repaint the selected identifier cards.
     */
    private void classifyRefreshedAppsForGrid(List<Item> snapshot,
                                               Map<String, Item> previous) {
        if (snapshot == null || snapshot.isEmpty()) return;
        for (Item item : snapshot) {
            if (item == null || item.scanComplete || TextUtils.isEmpty(item.sourceDir)
                    || TextUtils.isEmpty(item.pkg)) continue;
            Item installedBeforeRefresh = previous.get(item.pkg);
            if (installedBeforeRefresh != null
                    && installedBeforeRefresh.lastUpdateTime == item.lastUpdateTime) continue;
            if (!refreshSdkScanPackages.add(item.pkg)) continue;

            try {
                sdkScanWorkers.execute(() -> {
                    List<String> providers;
                    try {
                        // SdkScanner reads DEX entries from the installed base/split APKs and
                        // delegates signature matching to ProviderSignatureDetector.
                        providers = SdkScanner.scan(item.sourceDir,
                                item.splitSourceDirs == null ? null : item.splitSourceDirs.clone());
                    } catch (RuntimeException error) {
                        providers = Collections.emptyList();
                    }
                    writeSdkScanCache(item.pkg, item.firstInstallTime,
                            item.lastUpdateTime, providers);
                    final List<String> detected = new ArrayList<>(providers);
                    runOnUiThread(() -> {
                        refreshSdkScanPackages.remove(item.pkg);
                        if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                        Item current = findItem(item.pkg);
                        if (current == null || current.lastUpdateTime != item.lastUpdateTime) return;
                        current.detectedProviders = detected;
                        current.scanComplete = true;
                        applyTileVisual(current.pkg, selectedItem != null
                                && current.pkg.equals(selectedItem.pkg));
                    });
                });
            } catch (RuntimeException error) {
                refreshSdkScanPackages.remove(item.pkg);
            }
        }
    }

    private void loadAppIconsInBackground(List<Item> snapshot) {
        PackageManager pm = getPackageManager();
        for (Item item : snapshot) {
            if (Thread.currentThread().isInterrupted()) return;
            final Drawable icon;
            try {
                icon = pm.getApplicationIcon(item.pkg);
            } catch (PackageManager.NameNotFoundException | RuntimeException error) {
                continue;
            }
            runOnUiThread(() -> {
                if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                Item current = findItem(item.pkg);
                AppTile tile = appTiles.get(item.pkg);
                if (current == null || tile == null) return;
                current.icon = icon;
                tile.icon.setImageDrawable(icon);
                tile.icon.setAlpha(selectedItem != null && item.pkg.equals(selectedItem.pkg)
                        || !candidateProviders(current).isEmpty() ? 1f : 0.78f);
            });
        }
    }

    private void checkRootAccess() {
        if (rootCheckInProgress || checkRootButton == null) return;
        pauseBackgroundPrewarm();
        // Invalidate an older selection immediately; after the user approves Root, only
        // the app currently selected in the grid is re-read.
        selectionGeneration++;
        Future<?> previousSelection = activeSelectionTask;
        if (previousSelection != null) previousSelection.cancel(true);
        activeSelectionTask = null;

        rootCheckInProgress = true;
        checkRootButton.setEnabled(false);
        checkRootButton.setText("CHECKING…");
        setScanStatus(ScanStatus.SCANNING);

        workers.execute(() -> {
            boolean hasRoot = RootAttributionScanner.checkRoot();
            runOnUiThread(() -> {
                rootCheckInProgress = false;
                if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                checkRootButton.setEnabled(true);
                if (hasRoot) {
                    state.edit().putBoolean(ROOT_VERIFIED, true).apply();
                    checkRootButton.setVisibility(View.GONE);
                    Item currentSelection = selectedItem;
                    if (currentSelection != null) {
                        long requestId = ++selectionGeneration;
                        showSelectedAppOrScan(currentSelection, requestId);
                    } else {
                        setScanStatus(ScanStatus.READY);
                        resumeBackgroundPrewarm();
                    }
                } else {
                    state.edit().putBoolean(ROOT_VERIFIED, false).apply();
                    checkRootButton.setVisibility(View.VISIBLE);
                    checkRootButton.setText("CHECK AGAIN");
                    setScanStatus(ScanStatus.FAILED);
                    Toast.makeText(this,
                            "Root unavailable. SDK detection remains available.", Toast.LENGTH_LONG).show();
                }
            });
        });
    }

    private List<String> readSdkScanCache(String packageName, long firstInstallTime, long updateTime) {
        String encoded = state.getString(SDK_CACHE_PREFIX + packageName, null);
        if (encoded == null) return null;
        int separator = encoded.indexOf('|');
        if (separator <= 0) return null;
        try {
            String[] stamps = encoded.substring(0, separator).split(":", -1);
            if (stamps.length != 2 || Long.parseLong(stamps[0]) != firstInstallTime
                    || Long.parseLong(stamps[1]) != updateTime) return null;
        } catch (NumberFormatException ignored) {
            return null;
        }
        List<String> providers = new ArrayList<>();
        String values = encoded.substring(separator + 1);
        if (!values.isEmpty()) {
            for (String value : values.split(",")) {
                if (Provider.ORDERED.contains(value) && !providers.contains(value)) {
                    providers.add(value);
                }
            }
        }
        return providers;
    }

    private void writeSdkScanCache(String packageName, long firstInstallTime, long updateTime, List<String> providers) {
        StringBuilder encoded = new StringBuilder().append(firstInstallTime).append(':')
                .append(updateTime).append('|');
        if (providers != null) {
            for (String provider : Provider.ORDERED) {
                if (!providers.contains(provider)) continue;
                if (encoded.charAt(encoded.length() - 1) != '|') encoded.append(',');
                encoded.append(provider);
            }
        }
        state.edit().putString(SDK_CACHE_PREFIX + packageName, encoded.toString()).apply();
    }

    private List<Item> queryLauncherApps(Map<String, Item> previous) {
        return queryLauncherApps(previous, false);
    }

    /** UPDATE APPS must preserve every stored identifier/root-provider record. */
    private List<Item> queryLauncherAppsForRefresh(Map<String, Item> previous) {
        return queryLauncherApps(previous, true);
    }

    private List<Item> queryLauncherApps(Map<String, Item> previous,
                                         boolean preserveStoredProviderState) {
        PackageManager pm = getPackageManager();
        Intent query = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
        List<ResolveInfo> results = pm.queryIntentActivities(query, 0);
        Map<String, Item> unique = new LinkedHashMap<>();
        for (ResolveInfo ri : results) {
            if (ri.activityInfo == null) continue;
            String pkg = ri.activityInfo.packageName;
            if (pkg.equals(getPackageName()) || unique.containsKey(pkg)) continue;
            try {
                ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
                Item old = previous.get(pkg);
                Item item = new Item();
                item.pkg = pkg;
                item.sourceDir = ai.sourceDir;
                item.splitSourceDirs = ai.splitSourceDirs;
                android.content.pm.PackageInfo packageInfo = pm.getPackageInfo(pkg, 0);
                long packageUpdateTime = packageInfo.lastUpdateTime;
                item.lastUpdateTime = packageUpdateTime;
                item.firstInstallTime = packageInfo.firstInstallTime;
                if (old != null && old.lastUpdateTime == packageUpdateTime) {
                    // Reuse stable data so a simple refresh does not reload every icon or re-scan APKs.
                    item.label = old.label;
                    item.icon = old.icon != null ? old.icon : pm.getDefaultActivityIcon();
                    item.detectedProviders = old.detectedProviders;
                    item.rootProviders = old.rootProviders;
                    item.scanComplete = old.scanComplete;
                } else {
                    item.label = String.valueOf(ri.loadLabel(pm));
                    // Defer potentially slow icon decoding until after app names render.
                    item.icon = pm.getDefaultActivityIcon();
                    // During UPDATE APPS, never clear persisted root-provider evidence or IDs.
                    if (old != null && !preserveStoredProviderState) {
                        store.clearRootProviders(pkg);
                    }
                    List<String> cachedProviders = readSdkScanCache(pkg,
                            item.firstInstallTime, packageUpdateTime);
                    item.detectedProviders = cachedProviders == null
                            ? Collections.emptyList() : cachedProviders;
                    item.scanComplete = cachedProviders != null;
                    item.rootProviders = store.getRootProviders(pkg);
                }
                unique.put(pkg, item);
            } catch (PackageManager.NameNotFoundException ignored) {
                // The package may have been removed during enumeration.
            }
        }
        List<Item> loaded = new ArrayList<>(unique.values());
        // Newest installations first; last update time breaks ties.
        Collections.sort(loaded, (left, right) -> {
            int installOrder = Long.compare(right.firstInstallTime, left.firstInstallTime);
            if (installOrder != 0) return installOrder;
            int updateOrder = Long.compare(right.lastUpdateTime, left.lastUpdateTime);
            return updateOrder != 0 ? updateOrder
                    : left.label.compareToIgnoreCase(right.label);
        });
        return loaded;
    }

    private void scanProvidersForAllApps(List<Item> snapshot) {
        if (snapshot == null || snapshot.isEmpty()) return;
        Future<?> startupScan = startupDexTask;
        if (startupScan != null && !startupScan.isDone()) return;
        workers.execute(() -> classifyAppsInBackground(snapshot));
    }


    /** A list refresh never calls this method. Every app tap requests a fresh ID read. */
    private void startSelectedAppScan(Item item, long requestId) {
        if (item == null || !appScreenVisible) return;
        pauseBackgroundPrewarm();
        final String pkg = item.pkg;
        Future<?> inFlight = activeSelectionTasksByPackage.get(pkg);
        if (inFlight != null && !inFlight.isDone()) {
            activeSelectionTask = inFlight;
            return;
        }
        if (inFlight != null) activeSelectionTasksByPackage.remove(pkg, inFlight);

        if (!item.scanComplete) cancelSdkScanForPackage(pkg);
        final long started = System.nanoTime();
        final String header = ScanTraceLogger.selectionHeader(item.label, pkg,
                Build.VERSION.SDK_INT, Build.SUPPORTED_ABIS, item.detectedProviders,
                selectedProvider, state.getBoolean(ROOT_VERIFIED, false));
        final String sourceDir = item.sourceDir;
        final String[] splitDirs = item.splitSourceDirs == null ? null : item.splitSourceDirs.clone();
        final boolean rootVerified = state.getBoolean(ROOT_VERIFIED, false);
        final String requestedProvider = selectedProvider;
        final boolean requestedProviderManuallyChosen = selectedProviderManuallyChosen;
        final boolean dexScanned = item.scanComplete;
        final List<String> cachedDex = new ArrayList<>(item.detectedProviders);
        final SessionLogEntry log = beginSessionLog(item.label, pkg, requestedProvider,
                "DEX scan started; root extraction pending.", header);
        activeSessionLogEntry = log;

        FutureTask<Void> task = new FutureTask<Void>(() -> {
            try {
                runSelectedAppScan(item, started, pkg, sourceDir, splitDirs, rootVerified,
                        requestedProvider, requestedProviderManuallyChosen,
                        dexScanned, cachedDex, log, header);
            } catch (RuntimeException error) {
                String failedReport = ScanTraceLogger.append(header, "BACKGROUND SCAN EXCEPTION",
                        error.getClass().getSimpleName() + ": " + error.getMessage());
                runOnUiThread(() -> {
                    if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                    if (isSelectedPackage(pkg)) setScanStatus(ScanStatus.FAILED);
                    finishSessionLog(log, "FAILED",
                            "Background scan failed: " + error.getClass().getSimpleName(),
                            failedReport,
                            Math.max(0L, (System.nanoTime() - started) / 1_000_000L));
                    if (activeSessionLogEntry == log) activeSessionLogEntry = null;
                });
            }
            return null;
        }) {
            @Override protected void done() {
                activeSelectionTasksByPackage.remove(pkg, this);
                if (activeSelectionTask == this) activeSelectionTask = null;
                if (isCancelled()) {
                    runOnUiThread(() -> {
                        if ("RUNNING".equals(log.status)) {
                            finishSessionLog(log, "CANCELLED",
                                    "Background scan was cancelled by an explicit lifecycle action.",
                                    log.report);
                        }
                    });
                }
                runOnUiThread(() -> {
                    if (activeSelectionTasksByPackage.isEmpty()) resumeBackgroundPrewarm();
                });
            }
        };

        synchronized (activeSelectionTasksByPackage) {
            Future<?> existing = activeSelectionTasksByPackage.get(pkg);
            if (existing != null && !existing.isDone()) {
                activeSelectionTask = existing;
                finishSessionLog(log, "CANCELLED",
                        "An existing background scan already covers this package.", header);
                if (activeSessionLogEntry == log) activeSessionLogEntry = null;
                return;
            }
            if (existing != null) activeSelectionTasksByPackage.remove(pkg, existing);
            activeSelectionTasksByPackage.put(pkg, task);
            activeSelectionTask = task;
        }
        selectionWorker.execute(task);
    }

    private boolean isSelectedPackage(String pkg) {
        return selectedItem != null && pkg != null && pkg.equals(selectedItem.pkg);
    }

    private void runSelectedAppScan(Item item, long started, String pkg,
                                    String sourceDir, String[] splitDirs, boolean rootVerified,
                                    String requestedProvider, boolean requestedProviderManuallyChosen,
                                    boolean dexScanned, List<String> cachedDex,
                                    SessionLogEntry log, String header) {
        if (Thread.currentThread().isInterrupted()) return;
        List<String> detected;
        try {
            detected = dexScanned ? cachedDex : SdkScanner.scan(sourceDir, splitDirs);
        } catch (RuntimeException error) {
            detected = Collections.emptyList();
        }
        if (Thread.currentThread().isInterrupted()) return;
        writeSdkScanCache(pkg, item.firstInstallTime, item.lastUpdateTime, detected);

        final List<String> dexResult = new ArrayList<>(detected);
        runOnUiThread(() -> {
            if (!appScreenVisible || isFinishing() || isDestroyed()) return;
            Item current = findItem(pkg);
            if (current == null) return;
            current.detectedProviders = dexResult;
            current.scanComplete = true;
            boolean selectedNow = isSelectedPackage(pkg);
            applyTileVisual(pkg, selectedNow);
            if (selectedNow) {
                if (!selectedProviderManuallyChosen) {
                    selectedProvider = preferredProvider(current);
                }
                renderSelection();
                updateTileVisuals();
            }
        });

        boolean rootSucceeded = false;
        boolean rootAttempted = false;
        String rootDiagnostic;
        String debugReport;
        synchronized (selectionRootScanLock) {
            lastDebugLog = ScanTraceLogger.selectionHeader(item.label, pkg,
                    Build.VERSION.SDK_INT, Build.SUPPORTED_ABIS, detected,
                    requestedProvider, rootVerified);
            persistDebugLogSnapshot(lastDebugLog);
            String extractionProvider = "all";
            boolean manualSingularSelection = requestedProviderManuallyChosen
                    && Provider.SINGULAR.equals(requestedProvider);
            if (rootVerified) {
                List<String> rootProviders = store.getRootProviders(pkg);
                Map<String, String> records = store.getForPackage(pkg);
                List<String> active = ProviderResolver.activeProviders(pkg, detected,
                        rootProviders, records, gaidValue);
                String remembered = state.getString("primary_provider::" + pkg, null);
                String providerForRead = requestedProvider;
                if (TextUtils.isEmpty(providerForRead)) {
                    providerForRead = Provider.isSupported(remembered) && active.contains(remembered)
                            ? remembered
                            : ProviderFallbackPolicy.preferredAfterRootEvidence(pkg, detected, rootProviders, records, gaidValue);
                }
                String saved = providerForRead == null ? null : store.get(pkg, providerForRead);
                boolean cachedReady = Provider.ADJUST.equals(providerForRead)
                        ? SingularValueValidator.isValidGaid(gaidValue)
                        : Provider.APPSFLYER.equals(providerForRead)
                        ? !TextUtils.isEmpty(SelectionExport.build(gaidValue, saved))
                        : hasExtractedIdentifier(providerForRead, saved);
                if (Provider.ADJUST.equals(providerForRead)) {
                    rootSucceeded = SingularValueValidator.isValidGaid(gaidValue);
                } else if (!cachedReady) {
                    rootAttempted = true;
                    Item scanTarget = new Item();
                    scanTarget.pkg = pkg;
                    boolean manualOtherProviderSelection = requestedProviderManuallyChosen
                            && Provider.isSupported(requestedProvider)
                            && !Provider.SINGULAR.equals(requestedProvider);
                    boolean singularDexPrimary = !detected.isEmpty()
                            && Provider.SINGULAR.equals(detected.get(0))
                            && !ProviderResolver.isPlaySimplePackage(pkg);
                    boolean singularOnly = Provider.SINGULAR.equals(providerForRead)
                            && (singularDexPrimary
                            || (rootProviders.contains(Provider.SINGULAR)
                            && !rootProviders.contains(Provider.APPSFLYER)
                            && !rootProviders.contains(Provider.ADJUST))
                            && !ProviderResolver.isPlaySimplePackage(pkg));
                    extractionProvider = manualSingularSelection
                            || (!manualOtherProviderSelection && singularOnly)
                            ? Provider.SINGULAR : "all";
                    rootSucceeded = runRootExtraction(Collections.singletonList(scanTarget),
                            Collections.singletonList(pkg), extractionProvider, false);
                } else {
                    rootSucceeded = true;
                }
            }
            if (!rootAttempted) {
                String skipped = !rootVerified
                        ? "Root extraction not attempted: UID 0 has not been verified."
                        : (rootSucceeded
                        ? "Per-app root extraction skipped: valid cached/device identifier already available."
                        : "Per-app root extraction not attempted for the selected provider.");
                lastDebugLog = ScanTraceLogger.append(lastDebugLog, "ROOT EXTRACTION", skipped);
                persistDebugLogSnapshot(lastDebugLog);
            }
            if (rootVerified && !Provider.SINGULAR.equals(extractionProvider)) {
                List<String> singularRootProviders = store.getRootProviders(pkg);
                Map<String, String> refreshed = store.getForPackage(pkg);
                String primary = ProviderFallbackPolicy.preferredAfterRootEvidence(pkg, detected,
                        singularRootProviders, refreshed, gaidValue);
                boolean selectedAppsFlyer = ProviderFallbackPolicy.shouldRunAppsFlyerFallback(
                        requestedProvider, requestedProviderManuallyChosen, primary,
                        refreshed.get(Provider.APPSFLYER), gaidValue);
                if (selectedAppsFlyer) {
                    rootAttempted = true;
                    Item appsFlyerTarget = new Item();
                    appsFlyerTarget.pkg = pkg;
                    appsFlyerTarget.label = item.label;
                    appsFlyerTarget.detectedProviders = new ArrayList<>(detected);
                    boolean fallbackOk = runRootExtraction(Collections.singletonList(appsFlyerTarget),
                            Collections.singletonList(pkg), Provider.APPSFLYER, false);
                    rootSucceeded = fallbackOk || rootSucceeded;
                    singularRootProviders = store.getRootProviders(pkg);
                    refreshed = store.getForPackage(pkg);
                    primary = ProviderFallbackPolicy.preferredAfterRootEvidence(pkg, detected,
                            singularRootProviders, refreshed, gaidValue);
                }
                String singularRecord = refreshed.get(Provider.SINGULAR);
                boolean selectedSingular = ProviderResolver.shouldRunSingularFallback(
                        requestedProvider, primary);
                if (selectedSingular && !ProviderResolver.hasUsableIdentifier(
                        Provider.SINGULAR, singularRecord, gaidValue)) {
                    rootAttempted = true;
                    Item singularTarget = new Item();
                    singularTarget.pkg = pkg;
                    singularTarget.label = item.label;
                    singularTarget.detectedProviders = new ArrayList<>(detected);
                    String diagnosticBefore = lastRootDiagnostic;
                    boolean fallbackOk = runRootExtraction(Collections.singletonList(singularTarget),
                            Collections.singletonList(pkg), Provider.SINGULAR, false);
                    if (!selectedSingular) lastRootDiagnostic = diagnosticBefore;
                    rootSucceeded = fallbackOk || rootSucceeded;
                }
            }
            rootDiagnostic = lastRootDiagnostic == null ? "" : lastRootDiagnostic;
            debugReport = lastDebugLog == null ? header : lastDebugLog;
        }
        if (rootSucceeded) {
            for (String provider : Provider.ORDERED) {
                prewarmedProviderKeys.add(prewarmKey(item, provider));
            }
        }

        final String report = debugReport;
        runOnUiThread(() -> publishSelectedAppScanResult(
                pkg, dexResult, log, started, rootVerified, requestedProvider,
                requestedProviderManuallyChosen, report));
    }

    private void publishSelectedAppScanResult(
            String pkg, List<String> dexResult, SessionLogEntry log, long started,
            boolean rootVerified, String requestedProvider,
            boolean requestedProviderManuallyChosen, String report) {
        if (!appScreenVisible || isFinishing() || isDestroyed()) return;

        boolean selectedNow = isSelectedPackage(pkg);
        if (selectedNow && isScanning) {
            long remainingMs = remainingRefreshingDelayMs();
            if (remainingMs > 0L) {
                refreshHandler.postDelayed(() -> publishSelectedAppScanResult(
                        pkg, dexResult, log, started, rootVerified, requestedProvider,
                        requestedProviderManuallyChosen, report), remainingMs);
                return;
            }
        }

        Item current = findItem(pkg);
        if (current != null) {
            current.detectedProviders = dexResult;
            current.rootProviders = store.getRootProviders(pkg);
            current.scanComplete = true;
        }
        selectedNow = current != null && isSelectedPackage(pkg);
        if (current != null) applyTileVisual(pkg, selectedNow);
        if (selectedNow) {
            stopRefreshingAnimation(true);
            selectedItem = current;
            if (!selectedProviderManuallyChosen) {
                selectedProvider = preferredProvider(current);
            }
            if (!TextUtils.isEmpty(gaidValue)) {
                setTextWithFade(gaidCard.value, gaidValue);
                gaidCard.value.setTextColor(0xFFD4AF37);
            }
            // Read the latest RecordStore values after every fallback phase has committed.
            renderSelection();
            updateTileVisuals();
            String selectedRecord = selectedProvider == null ? null : store.get(pkg, selectedProvider);
            boolean hasData = selectedProvider != null
                    && (Provider.ADJUST.equals(selectedProvider)
                    ? SingularValueValidator.isValidGaid(gaidValue)
                    : hasExtractedIdentifier(selectedProvider, selectedRecord));
            boolean appNotOpened = !hasData && appNotOpenedPackages.contains(pkg);
            setScanStatus(Provider.ADJUST.equals(selectedProvider)
                    ? ScanStatus.adjustResult(gaidValue)
                    : (appNotOpened ? ScanStatus.APP_NOT_OPENED
                    : (hasData ? ScanStatus.COMPLETED : ScanStatus.FAILED)));
            if (appNotOpened) showAppNotOpenedBanner();
            renderSecondaryProviderAction();
        }

        String operationProvider = requestedProviderManuallyChosen
                && Provider.isSupported(requestedProvider) ? requestedProvider
                : (selectedNow ? selectedProvider : requestedProvider);
        String operationRecord = operationProvider == null ? null : store.get(pkg, operationProvider);
        boolean operationOk = Provider.ADJUST.equals(operationProvider)
                ? SingularValueValidator.isValidGaid(gaidValue)
                : hasExtractedIdentifier(operationProvider, operationRecord);
        boolean appNotOpened = selectedNow && !operationOk && appNotOpenedPackages.contains(pkg);
        String summary = !rootVerified ? "FAILED: root access has not been verified."
                : (appNotOpened ? "APP_NOT_OPENED • USER MUST OPEN GAME ONCE"
                : sessionValueSummary(operationProvider, pkg, operationRecord, operationOk));
        log.provider = operationProvider == null ? "unknown" : operationProvider;
        finishSessionLog(log, operationOk ? "SUCCESS" : (appNotOpened ? "NOT INITIALIZED" : "FAILED"),
                summary, report,
                Math.max(0L, (System.nanoTime() - started) / 1_000_000L));
        if (activeSessionLogEntry == log) activeSessionLogEntry = null;
    }

    private String prewarmKey(Item item, String provider) {
        return item.pkg + "::" + item.lastUpdateTime + "::" + provider;
    }

    /** Called on the UI thread after SDK classification or a foreground scan completes. */
    private void requestBackgroundPrewarm() {
        if (prewarmPauseRequested || !activeSelectionTasksByPackage.isEmpty()
                || !appScreenVisible || isFinishing() || isDestroyed()
                || state == null || !state.getBoolean(ROOT_VERIFIED, false) || items.isEmpty()) return;
        Future<?> running = activePrewarmTask;
        if (running != null && !running.isDone()) return;

        // Wait for the complete DEX snapshot so the queue can be globally newest-installed-first.
        for (Item source : items) {
            if (source != null && !source.scanComplete) return;
        }

        List<Item> snapshot = new ArrayList<>();
        for (Item source : items) {
            if (source == null || !source.scanComplete || source.detectedProviders.isEmpty()) continue;
            Item copy = new Item();
            copy.pkg = source.pkg;
            copy.lastUpdateTime = source.lastUpdateTime;
            copy.firstInstallTime = source.firstInstallTime;
            copy.detectedProviders = new ArrayList<>(source.detectedProviders);
            copy.scanComplete = true;
            boolean hasPendingProvider = false;
            for (String provider : copy.detectedProviders) {
                if (Provider.isSupported(provider)
                        && !prewarmedProviderKeys.contains(prewarmKey(copy, provider))) {
                    hasPendingProvider = true;
                    break;
                }
            }
            if (hasPendingProvider) snapshot.add(copy);
        }
        snapshot.sort((left, right) -> {
            int installOrder = Long.compare(right.firstInstallTime, left.firstInstallTime);
            return installOrder != 0 ? installOrder
                    : Long.compare(right.lastUpdateTime, left.lastUpdateTime);
        });
        if (snapshot.isEmpty()) return;

        final long generation = ++prewarmGeneration;
        activePrewarmTask = bgPrewarmExecutor.submit(() -> {
            runBackgroundPrewarm(snapshot);
            runOnUiThread(() -> {
                if (generation == prewarmGeneration) activePrewarmTask = null;
                // A foreground tap can resume while the old su job is unwinding. In that
                // race, its earlier resume request may have seen the Future as not-done;
                // retry now, without clearing any newer prewarm Future.
                if (!prewarmPauseRequested) requestBackgroundPrewarm();
            });
        });
    }

    /** Restarts the next background batch only after foreground work has finished. */
    private void resumeBackgroundPrewarm() {
        prewarmPauseRequested = false;
        Future<?> running = activePrewarmTask;
        if (running != null && running.isDone()) activePrewarmTask = null;
        requestBackgroundPrewarm();
    }

    /** Let the current package scan finish; the foreground selection takes priority next. */
    private void pauseBackgroundPrewarm() {
        prewarmPauseRequested = true;
        prewarmGeneration++;
        // Intentionally do not cancel: the active su command must finish and persist its record.
    }

    private boolean shouldPauseBackgroundPrewarm() {
        return prewarmPauseRequested || Thread.currentThread().isInterrupted()
                || isFinishing() || isDestroyed();
    }

    /** Warm all detected first-party SDK stores in the background before a user taps. */
    private void runBackgroundPrewarm(List<Item> snapshot) {
        for (Item item : snapshot) {
            if (shouldPauseBackgroundPrewarm()) return;
            try {
                final RootAttributionScanner.Report report;
                boolean singularOnly = item.detectedProviders.contains(Provider.SINGULAR)
                        && !item.detectedProviders.contains(Provider.APPSFLYER)
                        && !item.detectedProviders.contains(Provider.ADJUST);
                String backgroundProvider = singularOnly ? Provider.SINGULAR : "all";
                synchronized (selectionRootScanLock) {
                    if (shouldPauseBackgroundPrewarm()) return;
                    report = RootAttributionScanner.scan(
                            Collections.singletonList(item.pkg), backgroundProvider, false);
                    if (!report.rootAvailable) {
                        prewarmPauseRequested = true;
                        return;
                    }
                    boolean completeScan = report.commandSucceeded && !report.timedOut;
                    Set<String> foundProviders = report.providersByPackage.get(item.pkg);
                    Map<String, String> records = report.recordsByPackage.get(item.pkg);
                    boolean hasPartialResults = (foundProviders != null && !foundProviders.isEmpty())
                            || (records != null && !records.isEmpty());
                    if (!completeScan && !hasPartialResults) {
                        for (String provider : Provider.ORDERED) {
                            prewarmedProviderKeys.add(prewarmKey(item, provider));
                        }
                        continue;
                    }
                    // Replace stale values only after a complete scan. On timeout or shell error,
                    // preserve existing records and merge every valid partial result discovered.
                    if (completeScan) {
                        store.clearRootProviders(item.pkg);
                        for (String provider : Provider.ORDERED) store.clearRecord(item.pkg, provider);
                    }
                    if (foundProviders != null) {
                        for (String found : foundProviders) store.markRootProvider(item.pkg, found);
                    }
                    if (records != null) {
                        for (Map.Entry<String, String> entry : records.entrySet()) {
                            String value = completeAppsFlyerUserAgent(entry.getKey(), entry.getValue());
                            store.save(item.pkg, entry.getKey(), value);
                        }
                    }

                    for (String provider : Provider.ORDERED) {
                        prewarmedProviderKeys.add(prewarmKey(item, provider));
                    }
                }
                if (!TextUtils.isEmpty(report.deviceGaid)) {
                    gaidValue = report.deviceGaid;
                    runOnUiThread(() -> {
                        if (!appScreenVisible || isFinishing() || isDestroyed() || gaidCard == null) return;
                        setTextWithFade(gaidCard.value, gaidValue);
                        gaidCard.value.setTextColor(0xFFD4AF37);
                        if (selectedItem != null && item.pkg.equals(selectedItem.pkg)) renderSelection();
                        updateTileVisuals();
                    });
                }
                runOnUiThread(() -> {
                    if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                    Item current = findItem(item.pkg);
                    if (current != null) {
                        current.rootProviders = store.getRootProviders(item.pkg);
                        updateTileVisuals();
                        if (selectedItem != null && item.pkg.equals(selectedItem.pkg)) {
                            selectedProvider = selectedProviderManuallyChosen
                                    ? selectedProvider : preferredProvider(current);
                            renderSelection();
                            if (Provider.ADJUST.equals(selectedProvider)) {
                                setScanStatus(ScanStatus.adjustResult(gaidValue));
                            } else {
                                setScanStatus(hasImmediateSelectionData(current)
                                        ? ScanStatus.COMPLETED : ScanStatus.FAILED);
                            }
                        }
                    }
                });
            } catch (IOException error) {
                for (String provider : Provider.ORDERED) {
                    prewarmedProviderKeys.add(prewarmKey(item, provider));
                }
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                return;
            } catch (SecurityException error) {
                for (String provider : Provider.ORDERED) {
                    prewarmedProviderKeys.add(prewarmKey(item, provider));
                }
            }
        }
    }


    /** Shows one secondary SDK only after its actual identifier has been extracted. */
    private void renderSecondaryProviderAction() {
        if (secondaryProviderRow == null) return;
        secondaryProviderRow.removeAllViews();
        if (selectedItem == null) {
            secondaryProviderRow.setVisibility(View.GONE);
            return;
        }
        String primary = preferredProvider(selectedItem);
        List<String> stored = availableProviders(selectedItem);
        String targetProvider = null;
        if (selectedProviderManuallyChosen && selectedProvider != null
                && !selectedProvider.equals(primary) && stored.contains(primary)) {
            targetProvider = primary;
        } else {
            for (String provider : stored) {
                if (!provider.equals(primary)) {
                    targetProvider = provider;
                    break;
                }
            }
        }
        if (targetProvider == null) {
            secondaryProviderRow.setVisibility(View.GONE);
            return;
        }
        final String target = targetProvider;
        TextView action = new TextView(this);
        action.setText("⌕  هل تبحث لهذه اللعبة عن معرفات " + Provider.displayName(target) + "؟");
        action.setTextColor(0xFFFFD86B);
        action.setTextSize(10f);
        action.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        action.setGravity(Gravity.CENTER);
        action.setPadding(dp(12), dp(6), dp(12), dp(6));
        GradientDrawable shape = new GradientDrawable();
        shape.setColor(0xFF0C0B08);
        shape.setCornerRadius(dp(10));
        shape.setStroke(dp(1), 0xFF8A6314);
        action.setBackground(new RippleDrawable(
                ColorStateList.valueOf(0x44E0BD4F), shape, null));
        action.setClickable(true);
        action.setFocusable(true);
        action.setOnClickListener(v -> {
            selectedProvider = target;
            selectedProviderManuallyChosen = !target.equals(primary);
            renderSelection();
            updateTileVisuals();
        });
        secondaryProviderRow.addView(action, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(34)));
        secondaryProviderRow.setVisibility(View.VISIBLE);
    }

    private boolean hasExtractedIdentifier(String provider, String record) {
        if (Provider.APPSFLYER.equals(provider)) {
            return SelectionExport.appsFlyerId(record) != null;
        }
        if (Provider.SINGULAR.equals(provider)) {
            return SelectionExport.singularSdid(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            return SingularValueValidator.isValidGaid(gaidValue);
        }
        return false;
    }

    private String preferredProvider(Item item) {
        if (item == null) return null;
        Map<String, String> records = store.getForPackage(item.pkg);
        String savedPrimary = state.getString("primary_provider::" + item.pkg, null);
        List<String> active = ProviderResolver.activeProviders(
                item.pkg, item.detectedProviders, item.rootProviders, records, gaidValue);
        if (Provider.isSupported(savedPrimary) && active.contains(savedPrimary)) return savedPrimary;
        return ProviderFallbackPolicy.preferredAfterRootEvidence(
                item.pkg, item.detectedProviders, item.rootProviders, records, gaidValue);
    }


    private boolean runRootExtraction(List<Item> loaded, List<String> packages) {
        return runRootExtraction(loaded, packages, "all", false);
    }

    private boolean runRootExtraction(List<Item> loaded, List<String> packages,
                                      String onlyProvider) {
        return runRootExtraction(loaded, packages, onlyProvider, false);
    }

    private boolean runRootExtraction(List<Item> loaded, List<String> packages,
                                      String onlyProvider, boolean deepScan) {
        return runRootExtraction(loaded, packages, onlyProvider, deepScan, 0L);
    }

    private boolean runRootExtraction(List<Item> loaded, List<String> packages,
                                      String onlyProvider, boolean deepScan, long timeoutMs) {
        return runRootExtraction(loaded, packages, onlyProvider, deepScan, timeoutMs, false);
    }

    private boolean runRootExtraction(List<Item> loaded, List<String> packages,
                                      String onlyProvider, boolean deepScan, long timeoutMs,
                                      boolean extractInstallId) {
        try {
            RootAttributionScanner.Report report = extractInstallId
                    ? RootAttributionScanner.scanInstallId(packages, getCacheDir())
                    : timeoutMs > 0
                    ? RootAttributionScanner.scanWithDiagnostics(
                    packages, onlyProvider, deepScan, timeoutMs, getCacheDir())
                    : RootAttributionScanner.scanWithDiagnostics(
                    packages, onlyProvider, deepScan, getCacheDir());
            String diagnosticPackage = packages == null || packages.isEmpty() ? "" : packages.get(0);
            Item diagnosticItem = findInList(loaded, diagnosticPackage);
            if (diagnosticItem == null || TextUtils.isEmpty(diagnosticItem.label)) {
                Item catalogItem = findItem(diagnosticPackage);
                if (catalogItem != null) diagnosticItem = catalogItem;
            }
            lastDebugLog = ScanTraceLogger.withEnvironment(report.trace,
                    diagnosticItem == null ? diagnosticPackage : diagnosticItem.label,
                    diagnosticPackage, Build.VERSION.SDK_INT, Build.SUPPORTED_ABIS,
                    diagnosticItem == null ? Collections.emptyList() : diagnosticItem.detectedProviders,
                    selectedProvider);
            lastDebugLog = ScanTraceLogger.append(lastDebugLog, "FILE PROVIDER DETECTION",
                    String.valueOf(report.providersByPackage.get(diagnosticPackage)));
            persistDebugLogSnapshot(lastDebugLog);
            lastRootScannedPackages = report.scannedPackages;
            lastRootRecordCount = 0;
            for (Map<String, String> records : report.recordsByPackage.values()) {
                lastRootRecordCount += records.size();
            }
            if (!TextUtils.isEmpty(report.deviceGaid)) gaidValue = report.deviceGaid;

            if (!report.rootAvailable) {
                lastRootDiagnostic = TextUtils.isEmpty(report.diagnostic)
                        ? "ROOT PERMISSION DENIED OR SHELL FAILED" : report.diagnostic.toUpperCase();
                return false;
            }
            if (report.commandSucceeded && packages != null) {
                for (String pkg : packages) {
                    if (report.appNotOpenedPackages.contains(pkg)) {
                        appNotOpenedPackages.add(pkg);
                    } else {
                        appNotOpenedPackages.remove(pkg);
                    }
                }
            }
            if (report.timedOut || !report.commandSucceeded) {
                lastRootDiagnostic = report.diagnostic;
            } else if ((deepScan || Provider.SINGULAR.equals(onlyProvider))
                    && !TextUtils.isEmpty(report.diagnostic)) {
                lastRootDiagnostic = report.diagnostic;
            } else if (report.scannedPackages == 0 && !TextUtils.isEmpty(report.deviceGaid)) {
                lastRootDiagnostic = "ROOT OK  •  DEVICE GAID READ";
            } else if (report.scannedPackages == 0) {
                lastRootDiagnostic = "ROOT OK  •  APP DATA DIRECTORY NOT FOUND";
            } else if (lastRootRecordCount == 0 && report.providersByPackage.isEmpty()) {
                lastRootDiagnostic = "ROOT OK  •  NO KNOWN SDK STORAGE KEYS FOUND";
            } else if (lastRootRecordCount == 0) {
                lastRootDiagnostic = "SDK STORAGE FOUND  •  ID VALUE NOT READABLE";
            } else {
                lastRootDiagnostic = "ROOT OK  •  " + lastRootRecordCount + " ID RECORDS READ";
            }

            // Clear old evidence only after a successful complete command; never on timeout.
            if (report.commandSucceeded) {
                for (String pkg : packages) {
                    if ("all".equals(onlyProvider)) {
                        store.clearRootProviders(pkg);
                        Item item = findInList(loaded, pkg);
                        if (item != null) item.rootProviders = new ArrayList<>();
                        for (String provider : Provider.ORDERED) store.clearRecord(pkg, provider);
                    } else if (Provider.isSupported(onlyProvider)) {
                        store.clearRecord(pkg, onlyProvider);
                    }
                }
            }
            for (Map.Entry<String, Set<String>> entry : report.providersByPackage.entrySet()) {
                Item item = findInList(loaded, entry.getKey());
                if (item != null) item.rootProviders = new ArrayList<>(entry.getValue());
                for (String provider : entry.getValue()) store.markRootProvider(entry.getKey(), provider);
            }
            for (Map.Entry<String, Map<String, String>> appEntry : report.recordsByPackage.entrySet()) {
                for (Map.Entry<String, String> record : appEntry.getValue().entrySet()) {
                    String value = completeAppsFlyerUserAgent(record.getKey(), record.getValue());
                    store.save(appEntry.getKey(), record.getKey(), value);
                }
            }
            if (report.timedOut) {
                lastRootDiagnostic = "ROOT SCAN TIME LIMIT • PARTIAL RESULTS PRESERVED";
            }
            return true;
        } catch (IOException | SecurityException error) {
            lastDebugLog = ScanTraceLogger.append(lastDebugLog, "ROOT COMMAND EXCEPTION",
                    error.getClass().getSimpleName() + ": " + error.getMessage());
            persistDebugLogSnapshot(lastDebugLog);
            lastRootDiagnostic = "ROOT COMMAND ERROR • " + error.getClass().getSimpleName().toUpperCase()
                    + (TextUtils.isEmpty(error.getMessage()) ? "" : " • " + error.getMessage());
            return false;
        } catch (InterruptedException error) {
            Thread.currentThread().interrupt();
            lastDebugLog = ScanTraceLogger.append(lastDebugLog, "ROOT COMMAND EXCEPTION",
                    "InterruptedException: selected-app scan cancelled");
            persistDebugLogSnapshot(lastDebugLog);
            lastRootDiagnostic = "ROOT SCAN CANCELLED";
            return false;
        }
    }


    private void scanInstallId() {
        if (selectedItem == null || !Provider.SINGULAR.equals(selectedProvider)) return;
        if (!state.getBoolean(ROOT_VERIFIED, false)) {
            setScanStatus(ScanStatus.FAILED);
            Toast.makeText(this, "Root access is required to read app-private data",
                    Toast.LENGTH_SHORT).show();
            return;
        }
        final Item target = selectedItem;
        final String pkg = target.pkg;
        Future<?> inFlight = activeSelectionTasksByPackage.get(pkg);
        if (inFlight != null && !inFlight.isDone()) return;
        final long started = System.nanoTime();
        pauseBackgroundPrewarm();
        final SessionLogEntry log = beginSessionLog(target.label, pkg, Provider.SINGULAR,
                "Extracting Singular Install ID.", lastDebugLog);
        activeSessionLogEntry = log;
        setScanStatus(ScanStatus.SCANNING);
        singularInstallValue.setText("REFRESHING...");
        singularInstallValue.setTextColor(REFRESHING_TEXT);
        refreshHandler.postDelayed(() -> {
            if (selectedItem != null && pkg.equals(selectedItem.pkg)
                    && singularInstallValue != null
                    && "REFRESHING...".contentEquals(singularInstallValue.getText())) {
                singularInstallValue.setText(ScanStatus.SCANNING);
            }
        }, 300L);
        FutureTask<Void> task = new FutureTask<Void>(() -> {
            final String installId;
            final boolean completed;
            final String diagnostic;
            final String report;
            synchronized (selectionRootScanLock) {
                boolean rootRead = runRootExtraction(Collections.singletonList(target),
                        Collections.singletonList(pkg), Provider.SINGULAR, true,
                        RootAttributionScanner.installIdScanTimeoutMs(), true);
                installId = SelectionExport.singularInstallId(store.get(pkg, Provider.SINGULAR));
                completed = rootRead && !lastRootDiagnostic.contains("TIME LIMIT");
                if (completed) singularInstallScanAttempted.add(pkg);
                diagnostic = lastRootDiagnostic == null ? "" : lastRootDiagnostic;
                report = lastDebugLog == null ? "" : lastDebugLog;
            }
            runOnUiThread(() -> {
                if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                Item current = findItem(pkg);
                if (current != null) {
                    current.rootProviders = store.getRootProviders(pkg);
                    applyTileVisual(pkg, isSelectedPackage(pkg));
                }
                boolean selectedNow = current != null && isSelectedPackage(pkg);
                if (selectedNow) {
                    selectedItem = current;
                    selectedSingularInstallId = installId;
                    renderSelection();
                    singularInstallValue.setText(TextUtils.isEmpty(installId)
                            ? (completed ? "NOT STORED BY SDK" : "TAP TO EXTRACT INSTALL ID")
                            : installId);
                    setScanStatus(!TextUtils.isEmpty(installId)
                            ? ScanStatus.COMPLETED : ScanStatus.FAILED);
                    updateTileVisuals();
                }
                boolean found = !TextUtils.isEmpty(installId);
                finishSessionLog(log, found ? "SUCCESS" : "FAILED",
                        found ? "Singular INSTALL_ID: " + installId
                                : (completed ? "SDK did not expose an Install ID." : "FAILED: " + diagnostic),
                        report, Math.max(0L, (System.nanoTime() - started) / 1_000_000L));
                if (activeSessionLogEntry == log) activeSessionLogEntry = null;
            });
            return null;
        }) {
            @Override protected void done() {
                activeSelectionTasksByPackage.remove(pkg, this);
                if (activeSelectionTask == this) activeSelectionTask = null;
                runOnUiThread(() -> {
                    if (activeSelectionTasksByPackage.isEmpty()) resumeBackgroundPrewarm();
                });
            }
        };
        synchronized (activeSelectionTasksByPackage) {
            Future<?> existing = activeSelectionTasksByPackage.get(pkg);
            if (existing != null && !existing.isDone()) return;
            activeSelectionTasksByPackage.put(pkg, task);
            activeSelectionTask = task;
        }
        selectionWorker.execute(task);
    }

    private Item findItem(String pkg) {
        return findInList(items, pkg);
    }

    private Item findInList(List<Item> list, String pkg) {
        for (Item item : list) if (item.pkg.equals(pkg)) return item;
        return null;
    }

    private void rebuildGrid() {
        if (appGrid == null) return;
        appGrid.removeAllViews();
        appTiles.clear();

        List<Item> visibleItems = new ArrayList<>();
        String query = appSearchQuery == null ? "" : appSearchQuery.trim()
                .toLowerCase(java.util.Locale.ROOT);
        for (Item candidate : items) {
            if (query.isEmpty()
                    || candidate.label.toLowerCase(java.util.Locale.ROOT).contains(query)
                    || candidate.pkg.toLowerCase(java.util.Locale.ROOT).contains(query)) {
                visibleItems.add(candidate);
            }
        }

        for (int index = 0; index < visibleItems.size(); index++) {
            Item item = visibleItems.get(index);
            FrameLayout tile = new FrameLayout(this);
            tile.setClipChildren(false);
            tile.setClipToPadding(false);
            boolean selected = selectedItem != null && selectedItem.pkg.equals(item.pkg);
            String providerLabel = categoryAndProvider(item);
            boolean hasProvider = !TextUtils.isEmpty(providerLabel);
            tile.setBackground(appTileDrawable(selected));
            tile.setElevation(dp(selected ? 8 : 2));
            tile.setTranslationZ(dp(selected ? 4 : 0));
            tile.setClickable(true);
            tile.setFocusable(true);
            tile.setOnClickListener(v -> onAppTap(item));

            LinearLayout content = new LinearLayout(this);
            content.setOrientation(LinearLayout.VERTICAL);
            content.setGravity(Gravity.CENTER);
            content.setPadding(dp(4), dp(22), dp(4), dp(5));
            tile.addView(content, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

            ImageView icon = new ImageView(this);
            icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
            icon.setImageDrawable(item.icon);
            icon.setContentDescription(item.label);
            icon.setAlpha(selected || hasProvider ? 1f : 0.78f);
            LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(44), dp(44));
            iconLp.bottomMargin = dp(3);
            content.addView(icon, iconLp);

            TextView name = new TextView(this);
            name.setText(item.label);
            name.setTextColor(selected ? 0xFFF5D061
                    : (hasProvider ? 0xFFECE7DA : 0xFF969696));
            name.setTextSize(12.0f);
            name.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            name.setGravity(Gravity.CENTER);
            name.setMaxLines(2);
            name.setEllipsize(TextUtils.TruncateAt.END);
            content.addView(name, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(33)));

            TextView kind = new TextView(this);
            kind.setText(providerLabel);
            kind.setVisibility(TextUtils.isEmpty(providerLabel) ? View.GONE : View.VISIBLE);
            kind.setTextColor(0xFFF5D061);
            kind.setTextSize(11.5f);
            kind.setLetterSpacing(0.02f);
            kind.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            kind.setGravity(Gravity.CENTER);
            kind.setSingleLine(true);
            kind.setEllipsize(TextUtils.TruncateAt.END);
            content.addView(kind, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(17)));

            SelectedNotchView selectionMark = new SelectedNotchView(this);
            selectionMark.setVisibility(selected ? View.VISIBLE : View.GONE);
            FrameLayout.LayoutParams badgeLp = new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(24), Gravity.TOP);
            tile.addView(selectionMark, badgeLp);

            GridLayout.LayoutParams lp = new GridLayout.LayoutParams(
                    GridLayout.spec(index / 4),
                    GridLayout.spec(index % 4, GridLayout.FILL, 1f));
            lp.width = 0;
            lp.height = dp(126);
            lp.setMargins(dp(3), dp(4), dp(3), dp(4));
            appGrid.addView(tile, lp);
            appTiles.put(item.pkg, new AppTile(tile, name, kind, selectionMark, icon));
        }
        lastVisualSelectionPackage = selectedItem == null ? null : selectedItem.pkg;
    }

        private void animateSelectedTile() {
        if (selectedItem == null) return;
        AppTile selected = appTiles.get(selectedItem.pkg);
        if (selected == null) return;
        View tile = selected.root;
        tile.animate().cancel();
        tile.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        tile.setScaleX(0.96f);
        tile.setScaleY(0.96f);
        tile.animate().scaleX(1f).scaleY(1f).setDuration(120L)
                .setInterpolator(FAST_OUT_SLOW_IN)
                .withEndAction(() -> tile.setLayerType(View.LAYER_TYPE_NONE, null))
                .start();
    }

    private void updateTileVisuals() {
        String current = selectedItem == null ? null : selectedItem.pkg;
        if (lastVisualSelectionPackage != null
                && !lastVisualSelectionPackage.equals(current)) {
            applyTileVisual(lastVisualSelectionPackage, false);
        }
        if (current != null) applyTileVisual(current, true);
        lastVisualSelectionPackage = current;
    }

    private void applyTileVisual(String packageName, boolean selected) {
        AppTile tile = appTiles.get(packageName);
        Item item = findItem(packageName);
        if (tile == null || item == null) return;
        String providerLabel = categoryAndProvider(item);
        boolean hasProvider = !TextUtils.isEmpty(providerLabel);
        tile.root.setBackground(appTileDrawable(selected));
        tile.root.setElevation(dp(selected ? 9 : 1));
        tile.root.setTranslationZ(dp(selected ? 5 : 0));
        animateSelectionNotch(tile.selectedMark, selected);
        tile.name.setTextColor(selected ? 0xFFF5D061
                : (hasProvider ? 0xFFECE7DA : 0xFF969696));
        tile.icon.setAlpha(selected || hasProvider ? 1f : 0.78f);
        tile.provider.setText(providerLabel);
        tile.provider.setVisibility(TextUtils.isEmpty(providerLabel) ? View.GONE : View.VISIBLE);
        tile.provider.setTextColor(0xFFF5D061);
    }

    private String categoryAndProvider(Item item) {
        String primary = preferredProvider(item);
        return primary == null ? "" : Provider.displayName(primary);
    }


    /** Providers whose actual IDs are already stored for this package. */
    private List<String> availableProviders(Item item) {
        if (item == null) return Collections.emptyList();
        Map<String, String> records = store.getForPackage(item.pkg);
        List<String> stored = new ArrayList<>();
        for (String provider : candidateProviders(item)) {
            String record = records.get(provider);
            boolean found = hasExtractedIdentifier(provider, record);
            if (Provider.ADJUST.equals(provider)) {
                found = item.rootProviders != null
                        && item.rootProviders.contains(Provider.ADJUST)
                        && SingularValueValidator.isValidGaid(gaidValue);
            }
            if (found && !stored.contains(provider)) stored.add(provider);
        }
        return stored;
    }

    /** Bundled SDK signatures and root-discovered stores, used only as scan candidates. */
    private List<String> candidateProviders(Item item) {
        if (item == null) return Collections.emptyList();
        return ProviderResolver.candidates(item.pkg, item.detectedProviders, item.rootProviders);
    }


    private void onAppTap(Item item) {
        if (item == null || !appScreenVisible) return;
        pauseBackgroundPrewarm();
        String previousPackage = selectedItem == null ? null : selectedItem.pkg;
        String previousProvider = selectedProvider;
        boolean previousManualChoice = selectedProviderManuallyChosen;
        Item current = findItem(item.pkg);
        selectedItem = current == null ? item : current;
        hideAppNotOpenedBannerNow();
        appNotOpenedPackages.remove(selectedItem.pkg);
        String firstSelectionKey = FIRST_SELECTION_PREF_PREFIX + selectedItem.pkg;
        boolean firstUserSelection = !state.getBoolean(firstSelectionKey, false);
        if (firstUserSelection) state.edit().putBoolean(firstSelectionKey, true).apply();

        List<String> detectedCandidates = selectedItem.detectedProviders == null
                ? Collections.emptyList() : selectedItem.detectedProviders;
        boolean keepManualChoice = item.pkg.equals(previousPackage) && previousManualChoice
                && detectedCandidates.contains(previousProvider)
                && (!ProviderResolver.isPlaySimplePackage(item.pkg)
                || Provider.ADJUST.equals(previousProvider));
        String savedProvider = state.getString("primary_provider::" + item.pkg, null);
        boolean restoreSavedChoice = Provider.isSupported(savedProvider)
                && detectedCandidates.contains(savedProvider)
                && availableProviders(selectedItem).contains(savedProvider)
                && (!ProviderResolver.isPlaySimplePackage(item.pkg)
                || Provider.ADJUST.equals(savedProvider));
        if (ProviderResolver.isPlaySimplePackage(item.pkg)
                && !Provider.ADJUST.equals(savedProvider)) {
            // Replace any stale AppsFlyer primary saved by the previous package exception.
            state.edit().putString("primary_provider::" + item.pkg, Provider.ADJUST).apply();
        }
        selectedProviderManuallyChosen = keepManualChoice || restoreSavedChoice;
        selectedProvider = keepManualChoice ? previousProvider
                : (restoreSavedChoice ? savedProvider : preferredProvider(selectedItem));
        long requestId = ++selectionGeneration;

        updateTileVisuals();
        animateSelectedTile();
        showSelectedAppOrScan(selectedItem, requestId, firstUserSelection);
    }

    /** Cycles the selected app's DEX-discovered SDKs from the existing title strip. */
    private void cycleSelectedProviderFromTitle() {
        if (selectedItem == null || !appScreenVisible) return;
        List<String> detected = candidateProviders(selectedItem);
        if (detected.size() < 2) return;

        int currentIndex = detected.indexOf(selectedProvider);
        String nextProvider = detected.get((currentIndex + 1 + detected.size()) % detected.size());
        selectedProvider = nextProvider;
        selectedProviderManuallyChosen = true;
        state.edit().putString("primary_provider::" + selectedItem.pkg, nextProvider).apply();

        long requestId = ++selectionGeneration;
        showSelectedAppOrScan(selectedItem, requestId);
    }

    private boolean hasImmediateSelectionData(Item item) {
        if (item == null || selectedProvider == null) return false;
        if (Provider.ADJUST.equals(selectedProvider)) {
            return SingularValueValidator.isValidGaid(gaidValue);
        }
        if (Provider.APPSFLYER.equals(selectedProvider)) {
            return hasExtractedIdentifier(Provider.APPSFLYER,
                    store.get(item.pkg, Provider.APPSFLYER));
        }
        return hasExtractedIdentifier(selectedProvider, store.get(item.pkg, selectedProvider));
    }

    private void showSelectedAppOrScan(Item item, long requestId) {
        showSelectedAppOrScan(item, requestId, false);
    }

    private void showSelectedAppOrScan(Item item, long requestId, boolean firstUserSelection) {
        if (item == null) return;
        hideAppNotOpenedBannerNow();
        final long operationStartedNanos = System.nanoTime();
        lastDebugLog = ScanTraceLogger.selectionHeader(item.label, item.pkg,
                Build.VERSION.SDK_INT, Build.SUPPORTED_ABIS, item.detectedProviders,
                selectedProvider, state.getBoolean(ROOT_VERIFIED, false));
        persistDebugLogSnapshot(lastDebugLog);

        boolean adjustSelection = Provider.ADJUST.equals(selectedProvider);
        boolean cachedData = hasImmediateSelectionData(item);
        if (!firstUserSelection && (adjustSelection || cachedData)) {
            renderCachedSelectionTransition();
            finishImmediateSelection(item, requestId, operationStartedNanos, adjustSelection);
            return;
        }

        // On the first user tap, show the animated acknowledgement for at least 450ms,
        // even when a background prewarm has already populated RecordStore.
        renderSelectionLoading();
        if (adjustSelection) {
            finishImmediateSelection(item, requestId, operationStartedNanos, true);
            return;
        }
        if (cachedData) {
            finishImmediateSelection(item, requestId, operationStartedNanos, false);
            return;
        }
        startSelectedAppScan(item, requestId);
    }

    private void renderCachedSelectionTransition() {
        stopRefreshingAnimation(true);
        renderSelection();
        renderSecondaryProviderAction();
        if (selectedAppText != null) {
            selectedAppText.setAlpha(0.82f);
            selectedAppText.animate().cancel();
            selectedAppText.animate().alpha(1f).setDuration(CACHED_SELECTION_TRANSITION_MS)
                    .setInterpolator(FAST_OUT_SLOW_IN).start();
        }
    }

    private void finishImmediateSelection(Item item, long requestId,
                                          long operationStartedNanos, boolean adjustSelection) {
        if (item == null || !appScreenVisible || isFinishing() || isDestroyed()
                || requestId != selectionGeneration || !isSelectedPackage(item.pkg)) return;

        long elapsedMs = Math.max(0L,
                (System.nanoTime() - operationStartedNanos) / 1_000_000L);
        long minimumMs = isScanning ? 450L : CACHED_SELECTION_TRANSITION_MS;
        long remainingMs = Math.max(0L, minimumMs - elapsedMs);
        if (remainingMs > 0L) {
            refreshHandler.postDelayed(() -> finishImmediateSelection(
                    item, requestId, operationStartedNanos, adjustSelection), remainingMs);
            return;
        }

        stopRefreshingAnimation(true);
        if (adjustSelection) {
            lastDebugLog = ScanTraceLogger.append(lastDebugLog, "SCAN RESULT",
                    "Adjust uses the device GAID. No per-app root storage extraction was requested.");
        } else {
            lastDebugLog = ScanTraceLogger.append(lastDebugLog, "SCAN RESULT",
                    "Valid identifier already available in the local RecordStore cache; no new root command was executed.");
            lastDebugLog = ScanTraceLogger.append(lastDebugLog, "CACHED FILE PROVIDERS",
                    String.valueOf(item.rootProviders));
        }
        persistDebugLogSnapshot(lastDebugLog);
        renderSelection();
        updateTileVisuals();

        String provider = selectedProvider;
        boolean adjustReady = SingularValueValidator.isValidGaid(gaidValue);
        boolean hasData = adjustSelection ? adjustReady : hasImmediateSelectionData(item);
        if (adjustSelection) {
            setScanStatus(adjustReady ? ScanStatus.COMPLETED : ScanStatus.READY);
        } else if (!hasData && appNotOpenedPackages.contains(item.pkg)) {
            setScanStatus(ScanStatus.APP_NOT_OPENED);
            showAppNotOpenedBanner();
        } else {
            setScanStatus(hasData ? ScanStatus.COMPLETED : ScanStatus.FAILED);
        }
        String resultSummary = adjustSelection
                ? (adjustReady ? "GAID: " + gaidValue : "GAID unavailable on this device.")
                : sessionValueSummary(provider, item.pkg, store.get(item.pkg, provider), hasData);
        addCompletedSessionLog(item.label, item.pkg, provider,
                hasData ? "SUCCESS" : "FAILED", resultSummary, lastDebugLog,
                Math.max(0L, (System.nanoTime() - operationStartedNanos) / 1_000_000L));
        resumeBackgroundPrewarm();
    }

    private void renderSelectionLoading() {
        if (providerCard == null || selectedAppText == null || selectedItem == null) return;
        startRefreshingAnimation();
        renderSelection();
        renderRefreshingIndicator();

        selectedAppText.setText(selectedItem.label + "  •  "
                + (selectedProvider == null ? "SCANNING SDK"
                : Provider.displayName(selectedProvider).toUpperCase() + " • UPDATING"));
        selectedAppText.setTextColor(0xFFFFD86B);
        renderSecondaryProviderAction();
        setScanStatus(ScanStatus.SCANNING);
    }

    private void startRefreshingAnimation() {
        isScanning = true;
        refreshingStartedNanos = System.nanoTime();
        refreshDots = 1;
        refreshHandler.removeCallbacks(refreshTicker);
        renderRefreshingIndicator();
        refreshHandler.postDelayed(refreshTicker, 350L);
    }

    private long remainingRefreshingDelayMs() {
        if (!isScanning) return 0L;
        long elapsedMs = Math.max(0L,
                (System.nanoTime() - refreshingStartedNanos) / 1_000_000L);
        return Math.max(0L, 450L - elapsedMs);
    }

    private void stopRefreshingAnimation(boolean finishScan) {
        refreshHandler.removeCallbacks(refreshTicker);
        if (finishScan) isScanning = false;
    }

    private void renderRefreshingIndicator() {
        if (!isScanning) return;
        String refreshing = ScanStatus.refreshing(refreshDots);

        // Deliberately mask cached values for the same 450ms feedback on every tap.
        if (providerCard != null) {
            setTextWithFade(providerCard.value, refreshing);
            providerCard.value.setTextColor(REFRESHING_TEXT);
        }
        if (fullExportCard != null) {
            setTextWithFade(fullExportCard.value, refreshing);
            fullExportCard.value.setTextColor(REFRESHING_TEXT);
        }
        if (Provider.SINGULAR.equals(selectedProvider)) {
            if (singularInstallValue != null) {
                singularInstallValue.setText(refreshing);
                singularInstallValue.setTextColor(REFRESHING_TEXT);
            }
            if (singularSdidValue != null) {
                singularSdidValue.setText(refreshing);
                singularSdidValue.setTextColor(REFRESHING_TEXT);
            }
        } else if (Provider.ADJUST.equals(selectedProvider)
                && adjustGaidCard != null && adjustGaidCard.root.getVisibility() == View.VISIBLE) {
            setTextWithFade(adjustGaidCard.value, refreshing);
            adjustGaidCard.value.setTextColor(REFRESHING_TEXT);
        }
    }

    private void renderProviderSelector(List<String> available) {
        if (providerSelectorRow == null) return;
        providerSelectorRow.removeAllViews();
        if (available == null || available.size() <= 1) {
            providerSelectorRow.setVisibility(View.GONE);
            return;
        }
        providerSelectorRow.setVisibility(View.VISIBLE);
        for (String provider : available) {
            TextView chip = new TextView(this);
            boolean selected = provider.equals(selectedProvider);
            chip.setText(Provider.displayName(provider).toUpperCase());
            chip.setTextColor(selected ? 0xFFFFD86B : 0xFFF5D061);
            chip.setTextSize(9.5f);
            chip.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            chip.setGravity(Gravity.CENTER);
            chip.setPadding(dp(12), dp(7), dp(12), dp(7));
            GradientDrawable shape = new GradientDrawable();
            shape.setColor(selected ? 0xFF3D2C0A : 0xFF0C0B08);
            shape.setCornerRadius(dp(12));
            shape.setStroke(dp(selected ? 2 : 1),
                    selected ? 0xFFE0BD4F : 0xFF3D2C0A);
            chip.setBackground(new RippleDrawable(
                    ColorStateList.valueOf(0x44E0BD4F), shape, null));
            chip.setClickable(true);
            chip.setFocusable(true);
            chip.setOnClickListener(v -> {
                selectedProvider = provider;
                selectedProviderManuallyChosen = true;
                if (selectedItem != null) {
                    state.edit().putString("primary_provider::" + selectedItem.pkg, provider).apply();
                }
                renderSelection();
                updateTileVisuals();

                if (selectedItem != null) {
                    long requestId = ++selectionGeneration;
                    showSelectedAppOrScan(selectedItem, requestId);
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, dp(32));
            if (providerSelectorRow.getChildCount() > 0) lp.leftMargin = dp(7);
            providerSelectorRow.addView(chip, lp);
        }
    }

    private void renderSelection() {
        if (providerCard == null || selectedAppText == null) return;

        // Reset the metric layout; Singular details now collapse with a short fade/expand.
        metricsRow.setVisibility(View.VISIBLE);
        adjustGaidCard.root.setVisibility(View.GONE);

        selectedProviderId = null;
        selectedFullExport = null;
        selectedSingularInstallId = null;
        selectedSingularSdid = null;
        selectedGaidValue = gaidValue;
        setTextWithFade(gaidCard.value, selectedGaidValue == null ? "NOT AVAILABLE" : selectedGaidValue);
        gaidCard.value.setTextColor(selectedGaidValue == null ? MUTED : 0xFFD4AF37);

        if (selectedItem == null) {
            setSingularPanelVisible(false);
            metricsRow.setVisibility(View.VISIBLE);
            adjustGaidCard.root.setVisibility(View.GONE);
            if (providerSelectorRow != null) providerSelectorRow.setVisibility(View.GONE);
            providerCard.heading.setText("02  APPS ID ****");
            setTextWithFade(providerCard.value, "SELECT AN APP");
            providerCard.value.setTextColor(MUTED);
            setTextWithFade(fullExportCard.value, "SELECT AN APP");
            fullExportCard.value.setTextColor(MUTED);
            selectedAppText.setText("TAP AN APP TO VIEW ITS ATTRIBUTION ID");
            selectedAppText.setTextColor(MUTED);
            refreshMetricCardGlows();
            return;
        }

        String primaryProvider = preferredProvider(selectedItem);
        if (selectedProvider == null || !candidateProviders(selectedItem).contains(selectedProvider)
                || (!selectedProviderManuallyChosen && !selectedProvider.equals(primaryProvider))) {
            selectedProvider = primaryProvider;
            selectedProviderManuallyChosen = false;
        }
        renderProviderSelector(Collections.emptyList());
        if (selectedProvider == null) {
            setSingularPanelVisible(false);
            metricsRow.setVisibility(View.VISIBLE);
            adjustGaidCard.root.setVisibility(View.GONE);
            if (isScanning) {
                providerCard.heading.setText("02  PROVIDER ID");
                selectedAppText.setText(selectedItem.label + "  •  SCANNING");
                selectedAppText.setTextColor(REFRESHING_TEXT);
                renderRefreshingIndicator();
                renderSecondaryProviderAction();
                refreshMetricCardGlows();
                return;
            }
            boolean hasCandidates = !candidateProviders(selectedItem).isEmpty();
            providerCard.heading.setText(hasCandidates ? "02  PROVIDER ID" : "02  APPS ID ****");
            setTextWithFade(providerCard.value, hasCandidates
                    ? "NO ACTIVE ID • SCAN AVAILABLE" : "NO PROVIDER FOUND");
            providerCard.value.setTextColor(MUTED);
            setTextWithFade(fullExportCard.value, hasCandidates
                    ? "SCAN TO SEARCH PROVIDER DATA" : "NO DATA FOUND");
            fullExportCard.value.setTextColor(MUTED);
            selectedAppText.setText(selectedItem.label + (hasCandidates
                    ? "  •  SDK DETECTED • NO ID YET" : "  •  NO ATTRIBUTION SDK DETECTED"));
            selectedAppText.setTextColor(MUTED);
            setSingularPanelVisible(false);
            renderSecondaryProviderAction();
            refreshMetricCardGlows();
            return;
        }

        String raw = store.get(selectedItem.pkg, selectedProvider);
        String providerName = Provider.displayName(selectedProvider);
        providerCard.heading.setText("02  " + providerName.toUpperCase() + " ID");

        if (Provider.APPSFLYER.equals(selectedProvider)) {
            setSingularPanelVisible(false);
            selectedProviderId = SelectionExport.appsFlyerId(raw);
            selectedFullExport = SelectionExport.build(gaidValue, raw);
            selectedAppText.setText(selectedItem.label + "  •  APPSFLYER");
        } else if (Provider.SINGULAR.equals(selectedProvider)) {
            selectedSingularSdid = SelectionExport.singularSdid(raw);
            selectedSingularInstallId = SelectionExport.singularInstallId(raw);
            selectedProviderId = selectedSingularSdid;
            String appGaid = gaidValue != null ? gaidValue : SelectionExport.singularGaid(raw);
            selectedGaidValue = appGaid;
            if (gaidValue == null && appGaid != null) {
                setTextWithFade(gaidCard.value, appGaid);
                gaidCard.value.setTextColor(0xFFD4AF37);
            }
            selectedFullExport = SelectionExport.buildSingular(gaidValue, raw);
            setSingularPanelVisible(true);
            String installPlaceholder = singularInstallScanAttempted.contains(selectedItem.pkg)
                    ? "NOT STORED BY SDK" : "TAP TO EXTRACT INSTALL ID";
            singularInstallValue.setText(TextUtils.isEmpty(selectedSingularInstallId)
                    ? installPlaceholder : selectedSingularInstallId);
            singularInstallValue.setTextColor(TextUtils.isEmpty(selectedSingularInstallId)
                    ? MUTED : 0xFFD4AF37);
            singularSdidValue.setText(TextUtils.isEmpty(selectedSingularSdid)
                    ? singularSdidFailureText() : selectedSingularSdid);
            singularSdidValue.setTextColor(TextUtils.isEmpty(selectedSingularSdid)
                    ? MUTED : 0xFFD4AF37);
            selectedAppText.setText(selectedItem.label + "  •  SINGULAR");
        } else if (Provider.ADJUST.equals(selectedProvider)) {
            setSingularPanelVisible(false);
            // Adjust mode intentionally exposes only the device advertising identifier.
            metricsRow.setVisibility(View.GONE);
            adjustGaidCard.root.setVisibility(View.VISIBLE);
            adjustGaidCard.heading.setText("GAID  •  ADVERTISING ID");
            setTextWithFade(adjustGaidCard.value, TextUtils.isEmpty(selectedGaidValue)
                    ? (isScanning ? ScanStatus.refreshing(refreshDots) : "GAID NOT AVAILABLE")
                    : selectedGaidValue);
            adjustGaidCard.value.setTextColor(TextUtils.isEmpty(selectedGaidValue)
                    ? (isScanning ? REFRESHING_TEXT : MUTED) : 0xFFD4AF37);
            selectedProviderId = selectedGaidValue;
            selectedFullExport = null;
            selectedAppText.setText(selectedItem.label + "  •  ADJUST");
            selectedAppText.setTextColor(WHITE);
            renderSecondaryProviderAction();
            if (isScanning && !SingularValueValidator.isValidGaid(selectedGaidValue)) {
                renderRefreshingIndicator();
            }
            refreshMetricCardGlows();
            return;
        } else {
            setSingularPanelVisible(false);
            selectedAppText.setText(selectedItem.label);
        }

        if (isScanning) {
            renderRefreshingIndicator();
            renderSecondaryProviderAction();
            refreshMetricCardGlows();
            return;
        }

        if (!TextUtils.isEmpty(selectedProviderId)) {
            setTextWithFade(providerCard.value, selectedProviderId);
            providerCard.value.setTextColor(0xFFD4AF37);
        } else {
            setTextWithFade(providerCard.value, raw == null ? "SDK FOUND • ID NOT FOUND" : "ID NOT FOUND");
            providerCard.value.setTextColor(MUTED);
        }
        if (!TextUtils.isEmpty(selectedFullExport)) {
            setTextWithFade(fullExportCard.value, compact(selectedFullExport, 36));
            fullExportCard.value.setTextColor(0xFFD4AF37);
            selectedAppText.setTextColor(WHITE);
        } else {
            setTextWithFade(fullExportCard.value, "EXPORT DATA NOT COMPLETE");
            fullExportCard.value.setTextColor(MUTED);
            selectedAppText.setTextColor(MUTED);
        }
        renderSecondaryProviderAction();
        refreshMetricCardGlows();
    }

    private void refreshMetricCardGlows() {
        if (providerCard != null) {
            providerCard.root.setBackground(!TextUtils.isEmpty(selectedProviderId)
                    ? readyMetricDrawable() : glassDrawable(false));
        }
        if (fullExportCard != null) {
            fullExportCard.root.setBackground(!TextUtils.isEmpty(selectedFullExport)
                    ? readyMetricDrawable() : glassDrawable(false));
        }
        if (adjustGaidCard != null) {
            boolean adjustReady = adjustGaidCard.root.getVisibility() == View.VISIBLE
                    && SingularValueValidator.isValidGaid(selectedGaidValue);
            adjustGaidCard.root.setBackground(adjustReady
                    ? readyMetricDrawable() : glassDrawable(false));
        }
    }

    private String singularSdidFailureText() {
        String diagnostic = lastRootDiagnostic == null ? "" : lastRootDiagnostic;
        String marker = "NO SDID • FILES:";
        int start = diagnostic.indexOf(marker);
        if (start < 0) return "NOT FOUND";
        String files = diagnostic.substring(start + marker.length()).trim();
        String text = "NOT FOUND • FILES: " + files;
        return text.length() <= 104 ? text : text.substring(0, 101) + "…";
    }

    private String compact(String text, int max) {
        if (text == null || text.length() <= max) return text;
        return text.substring(0, max - 1) + "…";
    }

    private void fetchGaidFromRoot() {
        if (!state.getBoolean(ROOT_VERIFIED, false)) return;
        workers.execute(() -> {
            try {
                RootAttributionScanner.Report report =
                        RootAttributionScanner.scan(Collections.emptyList(), Provider.ADJUST, false);
                if (!report.rootAvailable || TextUtils.isEmpty(report.deviceGaid)) return;
                gaidValue = report.deviceGaid;
                runOnUiThread(() -> {
                    if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                    setTextWithFade(gaidCard.value, gaidValue);
                    gaidCard.value.setTextColor(0xFFD4AF37);
                    renderSelection();
                    updateTileVisuals();
                    if (selectedItem != null && Provider.ADJUST.equals(selectedProvider)) {
                        setScanStatus(ScanStatus.adjustResult(gaidValue));
                    } else if (scanStatus != null && selectedItem == null) {
                        setScanStatus(ScanStatus.READY);
                    }
                });
            } catch (IOException | InterruptedException error) {
                if (error instanceof InterruptedException) Thread.currentThread().interrupt();
            }
        });
    }

    private void copyGaid() {
        copyValue("GAID", selectedGaidValue,
                "GAID is not available on this device or selected app");
    }

    private void copyProviderId() {
        String label = selectedProvider == null ? "App ID" : Provider.displayName(selectedProvider) + " ID";
        copyValue(label, selectedProviderId, "Select an app with an extracted provider ID first");
    }

    private void copyFullExport() {
        if (Provider.ADJUST.equals(selectedProvider)) {
            copyValue("GAID", selectedGaidValue, "GAID is not available on this device");
            return;
        }
        String label = Provider.SINGULAR.equals(selectedProvider)
                ? (selectedFullExport != null && selectedFullExport.split("\\|", -1).length >= 3
                ? "GAID|SDID|Install ID" : "GAID|SDID")
                : Provider.APPSFLYER.equals(selectedProvider)
                ? "GAID|AppsFlyer ID|AID|UA" : "FULL EXPORT";
        copyValue(label, selectedFullExport,
                "Full export is not ready. Check that the required identifiers are available.");
    }

    private SessionLogEntry beginSessionLog(String appName, String packageName,
                                             String provider, String summary, String report) {
        SessionLogEntry entry = new SessionLogEntry(
                appName, packageName, provider, "RUNNING", summary, report);
        synchronized (sessionLogs) {
            sessionLogs.add(entry);
            selectedSessionLogId = entry.id;
        }
        updateLogsButtonCount();
        persistDebugLogSnapshot(report);
        return entry;
    }

    private void addCompletedSessionLog(String appName, String packageName, String provider,
                                        String status, String summary, String report,
                                        long elapsedMs) {
        SessionLogEntry entry = new SessionLogEntry(
                appName, packageName, provider, status, summary, report);
        entry.elapsedMs = Math.max(0L, elapsedMs);
        synchronized (sessionLogs) {
            sessionLogs.add(entry);
            selectedSessionLogId = entry.id;
        }
        updateLogsButtonCount();
        persistDebugLogSnapshot(report);
    }

    private void finishSessionLog(SessionLogEntry entry, String status,
                                  String summary, String report) {
        long elapsed = entry == null ? 0L
                : Math.max(0L, (System.nanoTime() - entry.startedNanos) / 1_000_000L);
        finishSessionLog(entry, status, summary, report, elapsed);
    }

    private boolean isSessionLogPresent(SessionLogEntry target) {
        if (target == null) return false;
        synchronized (sessionLogs) {
            for (SessionLogEntry entry : sessionLogs) {
                if (entry == target) return true;
            }
        }
        return false;
    }

    private void finishSessionLog(SessionLogEntry entry, String status, String summary,
                                  String report, long elapsedMs) {
        if (entry == null || !isSessionLogPresent(entry)) return;
        entry.status = status == null ? "FAILED" : status;
        entry.summary = summary == null ? "" : summary;
        entry.report = report == null ? "" : report;
        entry.elapsedMs = Math.max(0L, elapsedMs);
        if (!"RUNNING".equals(entry.status) && activeSessionLogEntry == entry) {
            activeSessionLogEntry = null;
        }
        updateLogsButtonCount();
        persistDebugLogSnapshot(entry.report);
    }

    private String sessionValueSummary(String provider, String packageName,
                                       String record, boolean success) {
        if (Provider.ADJUST.equals(provider)) {
            return SingularValueValidator.isValidGaid(gaidValue)
                    ? "GAID: " + gaidValue : "FAILED: device GAID unavailable";
        }
        if (Provider.APPSFLYER.equals(provider)) {
            String exported = SelectionExport.build(gaidValue, record);
            return !TextUtils.isEmpty(exported) ? "AppsFlyer FULL EXPORT: " + exported
                    : (success ? "AppsFlyer data read; full export is incomplete."
                    : "FAILED: " + lastRootDiagnostic);
        }
        if (Provider.SINGULAR.equals(provider)) {
            String sdid = SelectionExport.singularSdid(record);
            String installId = SelectionExport.singularInstallId(record);
            String gaid = SelectionExport.singularGaid(record);
            if (!TextUtils.isEmpty(sdid) || !TextUtils.isEmpty(installId)) {
                return "GAID: " + safeLogValue(gaidValue != null ? gaidValue : gaid)
                        + " | SDID: " + safeLogValue(sdid)
                        + " | INSTALL_ID: " + safeLogValue(installId);
            }
            return "FAILED: " + (TextUtils.isEmpty(lastRootDiagnostic)
                    ? "No Singular identifier extracted" : lastRootDiagnostic);
        }
        return success ? "Scan completed; no selected provider value." :
                "FAILED: " + safeLogValue(lastRootDiagnostic);
    }

    private static String safeLogValue(String value) {
        return TextUtils.isEmpty(value) ? "NOT AVAILABLE" : value;
    }

    private void updateLogsButtonCount() {
        runOnUiThread(() -> {
            if (liveLogsDialog != null && liveLogsDialog.isShowing()) {
                refreshLiveLogsDialog();
            }
        });
    }

    private String buildAllSessionLogs() {
        StringBuilder all = new StringBuilder(4096);
        all.append("RENZOSCAN • LIVE SESSION LOGS\\n")
                .append("Session entries: ");
        synchronized (sessionLogs) { all.append(sessionLogs.size()); }
        all.append("\\nGenerated: ").append(new java.util.Date()).append("\\n");
        synchronized (sessionLogs) {
            for (int i = 0; i < sessionLogs.size(); i++) {
                SessionLogEntry entry = sessionLogs.get(i);
                all.append("\\n")
                        .append("==================================================\\n")
                        .append("#").append(i + 1).append(" • ")
                        .append(entry.appName).append(" [").append(entry.status).append("]\\n")
                        .append("Package: ").append(entry.packageName).append("\\n")
                        .append("Provider: ").append(entry.provider).append("\\n")
                        .append("Time: ").append(entry.createdAt).append("\\n")
                        .append("Duration: ").append(entry.elapsedMs).append(" ms\\n")
                        .append("Summary: ").append(entry.summary).append("\\n")
                        .append(entry.report == null ? "" : entry.report).append("\\n");
            }
        }
        return all.toString();
    }

    private void openLiveLogs() {
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(12), dp(12), dp(12), dp(12));
        GradientDrawable surface = new GradientDrawable();
        surface.setColor(0xFF08090B);
        surface.setCornerRadius(dp(18));
        surface.setStroke(dp(1), 0xFF80652D);
        root.setBackground(surface);

        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setOrientation(LinearLayout.HORIZONTAL);

        LinearLayout heading = new LinearLayout(this);
        heading.setOrientation(LinearLayout.VERTICAL);
        heading.setLayoutParams(new LinearLayout.LayoutParams(0,
                ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView title = new TextView(this);
        title.setText("RENZO • LIVE LOGS");
        title.setTextColor(0xFFE5C158);
        title.setTextSize(15f);
        title.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        heading.addView(title);

        liveLogsCount = new TextView(this);
        liveLogsCount.setTextColor(MUTED);
        liveLogsCount.setTextSize(9f);
        liveLogsCount.setText("SESSION OPERATIONS");
        heading.addView(liveLogsCount);
        header.addView(heading);

        TextView close = new TextView(this);
        close.setText("✕");
        close.setTextColor(WHITE);
        close.setTextSize(16f);
        close.setGravity(Gravity.CENTER);
        close.setBackground(glassDrawable(false));
        close.setPadding(dp(12), dp(7), dp(12), dp(7));
        close.setOnClickListener(v -> dialog.dismiss());
        header.addView(close);
        root.addView(header);

        TextView listCaption = new TextView(this);
        listCaption.setText("SESSION OPERATIONS");
        listCaption.setTextColor(0xFFE0BD4F);
        listCaption.setTextSize(9f);
        listCaption.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        listCaption.setPadding(dp(2), dp(9), 0, dp(4));
        root.addView(listCaption);

        ScrollView listScroll = new ScrollView(this);
        listScroll.setFillViewport(true);
        liveLogsRows = new LinearLayout(this);
        liveLogsRows.setOrientation(LinearLayout.VERTICAL);
        listScroll.addView(liveLogsRows, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        LinearLayout.LayoutParams listLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(155));
        root.addView(listScroll, listLp);

        TextView detailCaption = new TextView(this);
        detailCaption.setText("SELECTED DIAGNOSTIC REPORT");
        detailCaption.setTextColor(0xFFE0BD4F);
        detailCaption.setTextSize(9f);
        detailCaption.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        detailCaption.setPadding(dp(2), dp(9), 0, dp(4));
        root.addView(detailCaption);

        ScrollView detailScroll = new ScrollView(this);
        detailScroll.setFillViewport(true);
        liveLogsDetails = new TextView(this);
        liveLogsDetails.setTextColor(0xFFFFF3C4);
        liveLogsDetails.setTextSize(9f);
        liveLogsDetails.setTypeface(Typeface.MONOSPACE);
        liveLogsDetails.setTextIsSelectable(true);
        liveLogsDetails.setPadding(dp(9), dp(9), dp(9), dp(9));
        liveLogsDetails.setBackground(glassDrawable(false));
        detailScroll.addView(liveLogsDetails, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(detailScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setGravity(Gravity.CENTER);
        actions.setPadding(0, dp(9), 0, 0);
        actions.addView(createLogActionButton("COPY ALL LOGS",
                this::copyAllSessionLogs), new LinearLayout.LayoutParams(0, dp(40), 1f));
        actions.addView(createLogActionButton("COPY SELECTED",
                this::copySelectedSessionLog), new LinearLayout.LayoutParams(0, dp(40), 1f));
        actions.addView(createLogActionButton("CLEAR LOGS",
                this::clearSessionLogs), new LinearLayout.LayoutParams(0, dp(40), 1f));
        root.addView(actions);

        dialog.setContentView(root);
        dialog.setCanceledOnTouchOutside(true);
        dialog.setOnDismissListener(ignored -> {
            if (liveLogsDialog == dialog) {
                liveLogsDialog = null;
                liveLogsRows = null;
                liveLogsDetails = null;
                liveLogsCount = null;
            }
        });
        liveLogsDialog = dialog;
        dialog.show();
        if (dialog.getWindow() != null) {
            dialog.getWindow().setBackgroundDrawableResource(android.R.color.transparent);
            dialog.getWindow().setLayout(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        }
        synchronized (sessionLogs) {
            if (selectedSessionLogId == null && !sessionLogs.isEmpty()) {
                selectedSessionLogId = sessionLogs.get(sessionLogs.size() - 1).id;
            }
        }
        refreshLiveLogsDialog();
        SessionLogEntry selected = findSelectedSessionLog();
        if (selected != null) loadSessionInventoryIfNeeded(selected);
    }

    private TextView createLogActionButton(String label, Runnable action) {
        TextView button = new TextView(this);
        button.setText(label);
        button.setTextColor(0xFFE5C158);
        button.setTextSize(8f);
        button.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        button.setGravity(Gravity.CENTER);
        button.setPadding(dp(2), 0, dp(2), 0);
        button.setBackground(glassDrawable(false));
        button.setOnClickListener(v -> action.run());
        return button;
    }

    private void refreshLiveLogsDialog() {
        if (liveLogsDialog == null || !liveLogsDialog.isShowing()
                || liveLogsRows == null || liveLogsDetails == null) return;
        List<SessionLogEntry> snapshot;
        synchronized (sessionLogs) { snapshot = new ArrayList<>(sessionLogs); }
        if (liveLogsCount != null) {
            liveLogsCount.setText(snapshot.size() + " OPERATIONS • SESSION ONLY");
        }
        liveLogsRows.removeAllViews();
        if (snapshot.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("No operations recorded in this session yet.");
            empty.setTextColor(MUTED);
            empty.setTextSize(10f);
            empty.setGravity(Gravity.CENTER);
            empty.setPadding(0, dp(18), 0, dp(18));
            liveLogsRows.addView(empty);
            liveLogsDetails.setText("Select an app to start a diagnostic session.");
            return;
        }
        for (SessionLogEntry entry : snapshot) {
            TextView row = new TextView(this);
            String stateText = entry.status == null ? "UNKNOWN" : entry.status;
            row.setText(entry.appName + "  •  " + stateText + "\\n"
                    + entry.provider.toUpperCase(java.util.Locale.US)
                    + "  •  " + entry.elapsedMs + " ms  •  " + entry.createdAt);
            row.setTextColor("SUCCESS".equals(entry.status) ? 0xFFD4AF37
                    : ("RUNNING".equals(entry.status) ? 0xFFF5D061 : 0xFF8A6314));
            row.setTextSize(9f);
            row.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            row.setPadding(dp(9), dp(7), dp(9), dp(7));
            row.setBackground(entry.id.equals(selectedSessionLogId)
                    ? glassDrawable(true) : glassDrawable(false));
            LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            rowLp.bottomMargin = dp(4);
            liveLogsRows.addView(row, rowLp);
            row.setOnClickListener(v -> {
                selectedSessionLogId = entry.id;
                refreshLiveLogsDialog();
                loadSessionInventoryIfNeeded(entry);
            });
        }
        SessionLogEntry selected = findSelectedSessionLog();
        if (selected == null) selected = snapshot.get(snapshot.size() - 1);
        if (selected.inventoryLoading) {
            liveLogsDetails.setText(selected.report + "\\n[Collecting selected package file inventory…]");
        } else {
            String header = selected.appName + " [" + selected.status + "]\\n"
                    + "Package: " + selected.packageName + "\\n"
                    + "Provider: " + selected.provider + "\\n"
                    + "Elapsed: " + selected.elapsedMs + " ms\\n"
                    + "Result: " + selected.summary + "\\n\\n";
            liveLogsDetails.setText(header + selected.report);
        }
        if (!selected.inventoryLoaded && !selected.inventoryLoading
                && !"RUNNING".equals(selected.status)) {
            loadSessionInventoryIfNeeded(selected);
        }
    }

    private SessionLogEntry findSelectedSessionLog() {
        synchronized (sessionLogs) {
            for (int i = sessionLogs.size() - 1; i >= 0; i--) {
                SessionLogEntry entry = sessionLogs.get(i);
                if (entry.id.equals(selectedSessionLogId)) return entry;
            }
        }
        return null;
    }

    private void loadSessionInventoryIfNeeded(SessionLogEntry entry) {
        if (entry == null || entry.inventoryLoaded || entry.inventoryLoading
                || "RUNNING".equals(entry.status)) return;
        entry.inventoryLoading = true;
        refreshLiveLogsDialog();
        diagnosticInventoryWorker.submit(() -> {
            String inventory;
            try {
                inventory = RootAttributionScanner.collectDiagnosticInventory(
                        entry.packageName, getCacheDir());
            } catch (Exception error) {
                inventory = "Inventory collection failed: " + error.getClass().getSimpleName()
                        + ": " + error.getMessage();
            }
            if (!isSessionLogPresent(entry)) {
                entry.inventoryLoading = false;
                return;
            }
            entry.report = ScanTraceLogger.append(entry.report,
                    "ON-DEMAND FULL FILE INVENTORY", inventory);
            entry.inventoryLoaded = true;
            entry.inventoryLoading = false;
            persistDebugLogSnapshot(entry.report);
            runOnUiThread(() -> {
                if (!isFinishing() && !isDestroyed()) refreshLiveLogsDialog();
            });
        });
    }

    private void copyAllSessionLogs() {
        List<SessionLogEntry> snapshot;
        synchronized (sessionLogs) { snapshot = new ArrayList<>(sessionLogs); }
        if (snapshot.isEmpty()) {
            Toast.makeText(this, "No session logs to copy", Toast.LENGTH_SHORT).show();
            return;
        }
        boolean needsInventory = false;
        for (SessionLogEntry entry : snapshot) {
            if (!entry.inventoryLoaded && !"RUNNING".equals(entry.status)) {
                needsInventory = true;
                break;
            }
        }
        if (!needsInventory) {
            copySessionText("RENZOScan • All Logs",
                    buildAllSessionLogs(), "All session logs copied!");
            return;
        }
        Toast.makeText(this, "Collecting missing inventories for the session…",
                Toast.LENGTH_SHORT).show();
        diagnosticInventoryWorker.submit(() -> {
            for (SessionLogEntry entry : snapshot) {
                if (!isSessionLogPresent(entry) || entry.inventoryLoaded
                        || "RUNNING".equals(entry.status)) continue;
                if (entry.inventoryLoading) {
                    long deadline = System.currentTimeMillis() + 30000L;
                    while (entry.inventoryLoading && System.currentTimeMillis() < deadline) {
                        try { Thread.sleep(100L); }
                        catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                    if (entry.inventoryLoaded || !isSessionLogPresent(entry)
                            || entry.inventoryLoading) continue;
                }
                entry.inventoryLoading = true;
                String inventory;
                try {
                    inventory = RootAttributionScanner.collectDiagnosticInventory(
                            entry.packageName, getCacheDir());
                } catch (Exception error) {
                    inventory = "Inventory collection failed: "
                            + error.getClass().getSimpleName() + ": " + error.getMessage();
                }
                if (!isSessionLogPresent(entry)) continue;
                entry.report = ScanTraceLogger.append(entry.report,
                        "ON-DEMAND FULL FILE INVENTORY", inventory);
                entry.inventoryLoaded = true;
                entry.inventoryLoading = false;
                persistDebugLogSnapshot(entry.report);
            }
            String all = buildAllSessionLogs();
            runOnUiThread(() -> {
                if (!isFinishing() && !isDestroyed()) {
                    copySessionText("RENZOScan • All Logs", all,
                            "All session logs copied!");
                    refreshLiveLogsDialog();
                }
            });
        });
    }

    private void copySelectedSessionLog() {
        SessionLogEntry selected = findSelectedSessionLog();
        if (selected == null) {
            Toast.makeText(this, "Select a log entry first", Toast.LENGTH_SHORT).show();
            return;
        }
        String report = selected.appName + " [" + selected.status + "]\\n"
                + "Package: " + selected.packageName + "\\n"
                + "Provider: " + selected.provider + "\\n"
                + "Elapsed: " + selected.elapsedMs + " ms\\n"
                + "Result: " + selected.summary + "\\n\\n"
                + selected.report;
        if (selected.inventoryLoading) {
            Toast.makeText(this, "Inventory is still being collected", Toast.LENGTH_SHORT).show();
            return;
        }
        copySessionText("RENZOScan • Selected Log", report, "Selected log copied!");
    }

    private void copySessionText(String label, String value, String toast) {
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (clipboard == null) {
            Toast.makeText(this, "Clipboard unavailable", Toast.LENGTH_SHORT).show();
            return;
        }
        clipboard.setPrimaryClip(ClipData.newPlainText(label, value));
        Toast.makeText(this, toast, Toast.LENGTH_SHORT).show();
    }

    private void clearSessionLogs() {
        Future<?> running = activeSelectionTask;
        if (running != null) running.cancel(true);
        activeSelectionTask = null;
        ++selectionGeneration;
        synchronized (sessionLogs) { sessionLogs.clear(); }
        selectedSessionLogId = null;
        activeSessionLogEntry = null;
        lastDebugLog = "";
        synchronized (debugLogWriteLock) {
            ++debugLogWriteGeneration;
            try {
                File directory = getExternalFilesDir("diagnostics");
                File file = directory == null ? null : new File(directory, "RENZOScan_last_log.txt");
                if (file != null && file.exists()) file.delete();
            } catch (SecurityException ignored) { }
        }
        updateLogsButtonCount();
        refreshLiveLogsDialog();
        Toast.makeText(this, "Session logs cleared", Toast.LENGTH_SHORT).show();
    }

    private void persistDebugLogSnapshot(String report) {
        if (TextUtils.isEmpty(report)) return;
        final long generation = ++debugLogWriteGeneration;
        workers.submit(() -> {
            String fileContents;
            synchronized (sessionLogs) {
                if (sessionLogs.isEmpty()) return;
                fileContents = buildAllSessionLogs();
            }
            synchronized (debugLogWriteLock) {
                if (generation != debugLogWriteGeneration) return;
                try {
                    File directory = getExternalFilesDir("diagnostics");
                    if (directory == null || (!directory.isDirectory() && !directory.mkdirs())) return;
                    File target = new File(directory, "RENZOScan_last_log.txt");
                    try (FileOutputStream output = new FileOutputStream(target, false)) {
                        output.write(fileContents.getBytes(StandardCharsets.UTF_8));
                        output.flush();
                    }
                } catch (IOException | SecurityException ignored) {
                    // Clipboard export remains available even when external storage is unavailable.
                }
            }
        });
    }

    private void updateLatestSessionLogReport(String packageName, String report) {
        boolean updated = false;
        synchronized (sessionLogs) {
            for (int i = sessionLogs.size() - 1; i >= 0; i--) {
                SessionLogEntry entry = sessionLogs.get(i);
                if (!entry.packageName.equals(packageName)) continue;
                entry.report = report;
                entry.inventoryLoaded = true;
                selectedSessionLogId = entry.id;
                updated = true;
                break;
            }
        }
        if (!updated) {
            Item item = findItem(packageName);
            addCompletedSessionLog(item == null ? packageName : item.label,
                    packageName, selectedProvider, "INFO",
                    "Manual diagnostic inventory exported.", report, 0L);
        } else {
            persistDebugLogSnapshot(report);
            updateLogsButtonCount();
        }
    }



    private void copyValue(String label, String value, String missingMessage) {
        if (TextUtils.isEmpty(value)) {
            Toast.makeText(this, missingMessage, Toast.LENGTH_SHORT).show();
            return;
        }
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText(label, value));
        Toast.makeText(this, "Copied!", Toast.LENGTH_SHORT).show();
    }

    private Drawable glassDrawable(boolean strong) {
        int[] frameColors = strong
                ? new int[]{0xFF8A6314, 0xFFF5D061, 0xFFD4AF37}
                : new int[]{0x558A6314, 0x88D4AF37, 0x558A6314};
        int[] fillColors = strong
                ? new int[]{0xFF211806, 0xFF090806, 0xFF171108}
                : new int[]{0xFF171309, 0xFF080706, 0xFF100D08};
        GradientDrawable frame = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT, frameColors);
        frame.setCornerRadius(dp(14));
        GradientDrawable fill = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM, fillColors);
        fill.setCornerRadius(dp(13));
        fill.setStroke(dp(1), strong ? 0xBFF5D061 : 0x558A6314);
        android.graphics.drawable.LayerDrawable layered =
                new android.graphics.drawable.LayerDrawable(new Drawable[]{frame, fill});
        layered.setLayerInset(1, dp(1), dp(1), dp(1), dp(1));
        return new RippleDrawable(
                ColorStateList.valueOf(strong ? 0x44D4AF37 : 0x22D4AF37), layered, null);
    }

    private Drawable readyMetricDrawable() {
        GradientDrawable frame = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{0xFFD4AF37, 0xFFFFF3C4, 0xFFD4AF37});
        frame.setCornerRadius(dp(14));
        GradientDrawable fill = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF211806, 0xFF090806, 0xFF171108});
        fill.setCornerRadius(dp(13));
        fill.setStroke(dp(1), 0xA6F5D061);
        android.graphics.drawable.LayerDrawable layered =
                new android.graphics.drawable.LayerDrawable(new Drawable[]{frame, fill});
        layered.setLayerInset(1, dp(1), dp(1), dp(1), dp(1));
        return new RippleDrawable(ColorStateList.valueOf(0x55E0BD4F), layered, null);
    }

    

    private Drawable appTileDrawable(boolean selected) {
        GradientDrawable surface = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF12110E, 0xFF09090B});
        surface.setCornerRadius(dp(13));
        surface.setStroke(dp(1), selected ? 0xFFD4AF37 : 0x45D4AF37);
        return new RippleDrawable(
                ColorStateList.valueOf(selected ? 0x33D4AF37 : 0x1AD4AF37),
                surface, null);
    }

    private Drawable inactiveTileDrawable() {
        GradientDrawable outer = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF3D2C0A, 0xFF0C0B08, 0xFF3D2C0A});
        outer.setCornerRadius(dp(16));
        GradientDrawable inner = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF171309, 0xFF080706});
        inner.setCornerRadius(dp(15));
        inner.setStroke(dp(1), 0x338A6314);
        android.graphics.drawable.LayerDrawable layered =
                new android.graphics.drawable.LayerDrawable(new Drawable[]{outer, inner});
        layered.setLayerInset(1, dp(1), dp(1), dp(1), dp(1));
        return new RippleDrawable(ColorStateList.valueOf(0x22D4AF37), layered, null);
    }

    private Drawable rounded(int color, int strokeColor, float radiusPx) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(radiusPx);
        if (strokeColor != Color.TRANSPARENT) drawable.setStroke(dp(1), strokeColor);
        return drawable;
    }

    private int dp(float value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private void startBrandSparkleOnce() {
        if (brandSparklePlayed || brandStarGlint == null) return;
        brandSparklePlayed = true;
        brandStarGlint.postDelayed(() -> {
            if (!isFinishing() && !isDestroyed() && brandStarGlint != null) {
                brandStarGlint.playOnce();
            }
        }, 1050L);
    }

    @Override
    protected void onStart() {
        super.onStart();
        if (isScanning && appScreenVisible) {
            refreshHandler.removeCallbacks(refreshTicker);
            refreshHandler.post(refreshTicker);
        }
    }

    @Override
    protected void onStop() {
        refreshHandler.removeCallbacks(refreshTicker);
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        stopRefreshingAnimation(true);
        super.onDestroy();
        cancelActiveSdkScans();
        sdkScanWorkers.shutdownNow();
        workers.shutdownNow();
        appListWorker.shutdownNow();
        selectionWorker.shutdownNow();
        bgPrewarmExecutor.shutdownNow();
    }

    /** Lightweight premium black/gold background painted in Canvas, with no bitmap asset. */
    /** Custom metallic royal crest: layered facets, engraved rim and moving specular glint. */
    /** Sculpted five-peak crown. Only the upper rim receives a restrained 4-second glint. */
    private final class CrownMarkView extends View {
        private final Paint halo = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint metal = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint rim = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint facet = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint band = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint jewel = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint glint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path crown = new Path();
        private final Path upperRim = new Path();
        private final Path facetPath = new Path();
        private ValueAnimator rimAnimator;
        private float glintProgress;

        CrownMarkView(Context context) {
            super(context);
            halo.setStyle(Paint.Style.FILL);
            metal.setStyle(Paint.Style.FILL);
            rim.setStyle(Paint.Style.STROKE);
            rim.setStrokeJoin(Paint.Join.ROUND);
            rim.setStrokeCap(Paint.Cap.ROUND);
            facet.setStyle(Paint.Style.FILL);
            band.setStyle(Paint.Style.FILL);
            jewel.setStyle(Paint.Style.FILL);
            glint.setStyle(Paint.Style.FILL);
            setLayerType(View.LAYER_TYPE_HARDWARE, null);
        }

        @Override protected void onAttachedToWindow() {
            super.onAttachedToWindow();
            if (rimAnimator != null) rimAnimator.cancel();
            rimAnimator = ValueAnimator.ofFloat(0f, 1f);
            rimAnimator.setDuration(4000L);
            rimAnimator.setRepeatCount(ValueAnimator.INFINITE);
            rimAnimator.setInterpolator(new android.view.animation.LinearInterpolator());
            rimAnimator.addUpdateListener(value -> {
                glintProgress = (Float) value.getAnimatedValue();
                invalidate();
            });
            rimAnimator.start();
        }

        @Override protected void onDetachedFromWindow() {
            if (rimAnimator != null) {
                rimAnimator.cancel();
                rimAnimator = null;
            }
            super.onDetachedFromWindow();
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth(), h = getHeight();
            if (w <= 0f || h <= 0f) return;

            halo.setShader(new RadialGradient(w * 0.5f, h * 0.58f, h * 0.92f,
                    new int[]{0x665E461B, 0x283D2C0A, 0x003D2C0A},
                    null, Shader.TileMode.CLAMP));
            canvas.drawCircle(w * 0.5f, h * 0.56f, h * 0.92f, halo);

            crown.reset();
            crown.moveTo(w * 0.08f, h * 0.30f);
            crown.quadTo(w * 0.095f, h * 0.18f, w * 0.13f, h * 0.12f);
            crown.quadTo(w * 0.18f, h * 0.28f, w * 0.23f, h * 0.38f);
            crown.quadTo(w * 0.28f, h * 0.45f, w * 0.31f, h * 0.12f);
            crown.quadTo(w * 0.34f, h * 0.04f, w * 0.38f, h * 0.16f);
            crown.quadTo(w * 0.43f, h * 0.36f, w * 0.50f, h * 0.43f);
            crown.quadTo(w * 0.57f, h * 0.36f, w * 0.62f, h * 0.16f);
            crown.quadTo(w * 0.66f, h * 0.04f, w * 0.69f, h * 0.12f);
            crown.quadTo(w * 0.72f, h * 0.45f, w * 0.77f, h * 0.38f);
            crown.quadTo(w * 0.82f, h * 0.28f, w * 0.87f, h * 0.12f);
            crown.quadTo(w * 0.905f, h * 0.18f, w * 0.92f, h * 0.30f);
            crown.lineTo(w * 0.83f, h * 0.79f);
            crown.quadTo(w * 0.50f, h * 0.96f, w * 0.17f, h * 0.79f);
            crown.close();

            metal.setShader(new LinearGradient(0, h * 0.05f, 0, h * 0.96f,
                    new int[]{0xFFFFF3C4, 0xFFF5D061, 0xFFD4AF37, 0xFF8A6314, 0xFF3D2C0A},
                    new float[]{0f, 0.22f, 0.52f, 0.82f, 1f}, Shader.TileMode.CLAMP));
            metal.setShadowLayer(dp(2.4f), 0, dp(1.2f), 0xAA3D2C0A);
            canvas.drawPath(crown, metal);
            metal.clearShadowLayer();

            rim.setStrokeWidth(dp(1.05f));
            rim.setShader(new LinearGradient(0, 0, w, h,
                    new int[]{0xFFF5D061, 0xFFFFF3C4, 0xFFD4AF37},
                    null, Shader.TileMode.CLAMP));
            canvas.drawPath(crown, rim);

            facetPath.reset();
            facetPath.moveTo(w * 0.12f, h * 0.20f);
            facetPath.quadTo(w * 0.23f, h * 0.38f, w * 0.31f, h * 0.18f);
            facetPath.quadTo(w * 0.39f, h * 0.52f, w * 0.50f, h * 0.48f);
            facetPath.quadTo(w * 0.61f, h * 0.52f, w * 0.69f, h * 0.18f);
            facetPath.quadTo(w * 0.77f, h * 0.38f, w * 0.88f, h * 0.20f);
            facetPath.lineTo(w * 0.79f, h * 0.68f);
            facetPath.quadTo(w * 0.50f, h * 0.83f, w * 0.21f, h * 0.68f);
            facetPath.close();
            facet.setShader(new LinearGradient(0, h * 0.12f, w, h * 0.76f,
                    new int[]{0x55FFFFFF, 0x08FFFFFF, 0x0040300B},
                    null, Shader.TileMode.CLAMP));
            canvas.drawPath(facetPath, facet);

            band.setShader(new LinearGradient(0, h * 0.72f, 0, h * 0.96f,
                    new int[]{0xFFFFF3C4, 0xFFE5BC55, 0xFF8A6314},
                    null, Shader.TileMode.CLAMP));
            canvas.drawRoundRect(w * 0.16f, h * 0.72f, w * 0.84f, h * 0.92f,
                    dp(3), dp(3), band);
            rim.setShader(null);
            rim.setColor(0xFFFFE19A);
            rim.setStrokeWidth(dp(0.75f));
            canvas.drawRoundRect(w * 0.16f, h * 0.72f, w * 0.84f, h * 0.92f,
                    dp(3), dp(3), rim);
            rim.setColor(0x995A3D10);
            canvas.drawLine(w * 0.24f, h * 0.80f, w * 0.76f, h * 0.80f, rim);
            canvas.drawLine(w * 0.29f, h * 0.87f, w * 0.71f, h * 0.87f, rim);

            float[] tips = {0.13f, 0.31f, 0.50f, 0.69f, 0.87f};
            for (float tip : tips) {
                jewel.setShader(new RadialGradient(w * tip, h * 0.13f, dp(3.5f),
                        new int[]{0xFFFFF3C4, 0xFFF5D061, 0xFF8A6314},
                        null, Shader.TileMode.CLAMP));
                canvas.drawCircle(w * tip, h * (tip == 0.50f ? 0.43f : 0.12f),
                        dp(2.4f), jewel);
            }
            jewel.setShader(null);
            canvas.drawCircle(w * 0.50f, h * 0.82f, dp(1.8f), jewel);

            upperRim.reset();
            upperRim.moveTo(w * 0.08f, h * 0.30f);
            upperRim.quadTo(w * 0.095f, h * 0.18f, w * 0.13f, h * 0.12f);
            upperRim.quadTo(w * 0.18f, h * 0.28f, w * 0.23f, h * 0.38f);
            upperRim.quadTo(w * 0.28f, h * 0.45f, w * 0.31f, h * 0.12f);
            upperRim.quadTo(w * 0.34f, h * 0.04f, w * 0.38f, h * 0.16f);
            upperRim.quadTo(w * 0.43f, h * 0.36f, w * 0.50f, h * 0.43f);
            upperRim.quadTo(w * 0.57f, h * 0.36f, w * 0.62f, h * 0.16f);
            upperRim.quadTo(w * 0.66f, h * 0.04f, w * 0.69f, h * 0.12f);
            upperRim.quadTo(w * 0.72f, h * 0.45f, w * 0.77f, h * 0.38f);
            upperRim.quadTo(w * 0.82f, h * 0.28f, w * 0.87f, h * 0.12f);
            upperRim.quadTo(w * 0.905f, h * 0.18f, w * 0.92f, h * 0.30f);

            PathMeasure pathMeasure = new PathMeasure(upperRim, false);
            float[] position = new float[2];
            float[] tangent = new float[2];
            float pulse = (float) Math.sin(glintProgress * Math.PI);
            if (pathMeasure.getLength() > 0f
                    && pathMeasure.getPosTan(pathMeasure.getLength() * glintProgress,
                    position, tangent)) {
                glint.setShader(new RadialGradient(position[0], position[1], dp(8),
                        new int[]{0xCCFFF3C4, 0x66F5D061, 0x00D4AF37},
                        null, Shader.TileMode.CLAMP));
                glint.setAlpha((int) (220f * pulse));
                canvas.drawCircle(position[0], position[1], dp(8), glint);
                rim.setShader(null);
                rim.setColor(0xCCFFF3C4);
                rim.setStrokeWidth(dp(1.5f));
                canvas.drawCircle(position[0], position[1], dp(1.35f), rim);
            }
        }
    }

    /** A single star flare at the terminal of the wordmark; never loops or repeats. */
    private final class StarGlintView extends View {
        private final Paint glow = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint starPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint rayPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path star = new Path();
        private float progress;
        private ValueAnimator animator;

        StarGlintView(Context context) {
            super(context);
            setClickable(false);
            setFocusable(false);
            setLayerType(View.LAYER_TYPE_HARDWARE, null);
        }

        void playOnce() {
            if (animator != null) animator.cancel();
            animator = ValueAnimator.ofFloat(0f, 1f);
            animator.setDuration(1050L);
            animator.addUpdateListener(value -> {
                progress = (Float) value.getAnimatedValue();
                invalidate();
            });
            animator.addListener(new android.animation.AnimatorListenerAdapter() {
                @Override public void onAnimationEnd(android.animation.Animator animation) {
                    progress = 0f;
                    invalidate();
                    animator = null;
                }
            });
            animator.start();
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            if (progress <= 0f) return;
            float cx = getWidth() * 0.5f;
            float cy = getHeight() * 0.5f;
            float fade = progress < 0.22f ? progress / 0.22f
                    : (progress < 0.58f ? 1f : (1f - progress) / 0.42f);
            float scale = 0.55f + 0.45f * (float) Math.sin(Math.min(1f, progress) * Math.PI);
            canvas.save();
            canvas.translate(cx, cy);
            canvas.scale(scale, scale);

            glow.setShader(new RadialGradient(0, 0, dp(11),
                    new int[]{0xBFFFFFE5, 0x66F6D47B, 0x00E9B94E},
                    null, Shader.TileMode.CLAMP));
            glow.setAlpha((int) (255 * fade));
            canvas.drawCircle(0, 0, dp(11), glow);

            star.reset();
            for (int i = 0; i < 8; i++) {
                double angle = -Math.PI / 2d + i * Math.PI / 4d;
                float radius = dp((i % 2 == 0) ? 8f : 2.25f);
                float x = (float) (Math.cos(angle) * radius);
                float y = (float) (Math.sin(angle) * radius);
                if (i == 0) star.moveTo(x, y); else star.lineTo(x, y);
            }
            star.close();
            starPaint.setShader(new LinearGradient(0, -dp(8), 0, dp(8),
                    new int[]{0xFFFFFFFF, 0xFFFFE18A, 0xFFC68D2B},
                    null, Shader.TileMode.CLAMP));
            starPaint.setAlpha((int) (255 * fade));
            canvas.drawPath(star, starPaint);

            rayPaint.setColor(0xFFFFF6D8);
            rayPaint.setStrokeWidth(dp(0.7f));
            rayPaint.setAlpha((int) (190 * fade));
            canvas.drawLine(-dp(10), 0, dp(10), 0, rayPaint);
            canvas.drawLine(0, -dp(10), 0, dp(10), rayPaint);
            canvas.restore();
        }
    }


    /** Royal black-and-gold silk backdrop with edge wordmarks and a subtle hex engraving. */
    private final class RenzoBackgroundView extends View {
        private final Paint base = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint glow = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint watermark = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint accents = new Paint(Paint.ANTI_ALIAS_FLAG);
        private Shader baseShader;
        private RadialGradient goldGlow;

        RenzoBackgroundView(Context context) {
            super(context);
            watermark.setColor(0x16FFFFFF);
            watermark.setTextSize(dp(25));
            watermark.setTypeface(Typeface.create("sans-serif-black", Typeface.ITALIC));
            accents.setColor(0x1FC5A64B);
            accents.setStrokeWidth(dp(1));
            accents.setStyle(Paint.Style.STROKE);
        }

        @Override
        protected void onSizeChanged(int w, int h, int oldw, int oldh) {
            super.onSizeChanged(w, h, oldw, oldh);
            baseShader = new LinearGradient(0, 0, w, h,
                    new int[]{0xFF090A0D, 0xFF111318, 0xFF0B0C10},
                    null, Shader.TileMode.CLAMP);
            goldGlow = new RadialGradient(w * 0.88f, h * 0.12f,
                    Math.max(w, h) * 0.58f,
                    new int[]{0x263E2E0D, 0x1233260E, 0x00000000},
                    null, Shader.TileMode.CLAMP);
            base.setShader(baseShader);
            glow.setShader(goldGlow);
        }

        @Override
        protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            if (baseShader == null) {
                base.setColor(0xFF08090B);
                canvas.drawRect(0, 0, getWidth(), getHeight(), base);
            } else {
                canvas.drawRect(0, 0, getWidth(), getHeight(), base);
                canvas.drawRect(0, 0, getWidth(), getHeight(), glow);
            }

            canvas.save();
            canvas.rotate(-24, getWidth() / 2f, getHeight() / 2f);
            float stepX = dp(205);
            float stepY = dp(155);
            for (float y = -getHeight(); y < getHeight() * 2f; y += stepY) {
                for (float x = -getWidth(); x < getWidth() * 2f; x += stepX) {
                    canvas.drawText("RENZO", x, y, watermark);
                }
            }
            canvas.restore();

            float w = getWidth();
            float h = getHeight();
            canvas.drawLine(0, dp(156), dp(82), dp(92), accents);
            canvas.drawLine(w, dp(112), w - dp(90), dp(184), accents);
            canvas.drawLine(0, h - dp(116), dp(76), h - dp(194), accents);
            canvas.drawLine(w, h - dp(178), w - dp(82), h - dp(100), accents);
            canvas.drawCircle(w * 0.92f, h * 0.78f, dp(72), accents);
        }
    }

}
