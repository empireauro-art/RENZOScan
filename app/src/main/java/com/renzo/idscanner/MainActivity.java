package com.renzo.idscanner;

import android.app.Activity;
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
import android.graphics.RadialGradient;
import android.graphics.LinearGradient;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.os.Bundle;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.FrameLayout;
import android.widget.GridLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** RENZO ID Scanner. GAID and APK SDK detection work without root; private-data extraction is optional. */
public class MainActivity extends Activity {
    private static final int BLACK = Color.rgb(0, 0, 0);
    private static final int WHITE = Color.rgb(250, 250, 252);
    private static final int MUTED = Color.rgb(184, 190, 201);
    private static final int PANEL_TEXT = Color.rgb(238, 241, 247);
    private static final String STATE_PREFS = "renzo_state";
    private static final String ROOT_VERIFIED = "root_verified";
    private static final String INTRO_SHOWN = "team_cashauro_intro_shown";
    private static final String SDK_CACHE_PREFIX = "sdk_scan::";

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

    private static final class AppTile {
        final LinearLayout root;
        final TextView name;
        final TextView provider;
        final TextView selectedMark;
        final ImageView icon;

        AppTile(LinearLayout root, TextView name, TextView provider,
                TextView selectedMark, ImageView icon) {
            this.root = root;
            this.name = name;
            this.provider = provider;
            this.selectedMark = selectedMark;
            this.icon = icon;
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

    private final ExecutorService workers = Executors.newFixedThreadPool(2);
    // Keep package-manager refreshes isolated from root/DEX scans so UPDATE APPS stays responsive.
    private final ExecutorService appListWorker = Executors.newSingleThreadExecutor();
    // Serialize extraction; each new tap supersedes stale queued selection results.
    private final ExecutorService selectionWorker = Executors.newSingleThreadExecutor();
    private volatile Future<?> activeSelectionTask;
    // Catalog and APK SDK classification run while the branded intro is playing.
    private Future<List<Item>> startupCatalogTask;
    private volatile boolean startupPreparationRunning;
    private volatile boolean rootIndexingInProgress;
    private volatile boolean rootIndexComplete;
    private final Set<String> rootIndexedPackages =
            Collections.synchronizedSet(new HashSet<>());
    private final List<Item> items = new ArrayList<>();
    private final Map<String, AppTile> appTiles = new HashMap<>();
    private String lastVisualSelectionPackage;
    private RecordStore store;
    private SharedPreferences state;
    private FrameLayout host;
    private LinearLayout page;
    private GridLayout appGrid;
    private TextView appCount;
    private TextView scanStatus;
    private TextView updateAppsButton;
    private TextView checkRootButton;
    private TextView selectedAppText;
    private LinearLayout providerSelectorRow;
    private LinearLayout singularPanel;
    private TextView singularInstallValue;
    private TextView singularSdidValue;
    private LinearLayout metricsRow;
    private MetricCard gaidCard;
    private MetricCard adjustGaidCard;
    private MetricCard providerCard;
    private MetricCard fullExportCard;
    private volatile String gaidValue;
    private String selectedGaidValue;
    private Item selectedItem;
    private String selectedProvider;
    private boolean selectedProviderManuallyChosen;
    private String selectedProviderId;
    private String selectedFullExport;
    private String selectedSingularInstallId;
    private String selectedSingularSdid;
    private boolean appScreenVisible;
    private boolean appListRefreshRunning;
    private boolean appListRefreshQueued;
    private volatile long selectionGeneration;
    private volatile boolean rootCheckInProgress;
    private volatile String lastRootDiagnostic = "ROOT NOT CHECKED";
    private volatile int lastRootScannedPackages;
    private volatile int lastRootRecordCount;
    private boolean rootGateVisible;
    private TextView gateStatus;
    private TextView gateCheckButton;
    private TextView gateContinueButton;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new RecordStore(this);
        state = getSharedPreferences(STATE_PREFS, MODE_PRIVATE);
        getWindow().setStatusBarColor(BLACK);
        getWindow().setNavigationBarColor(BLACK);
        getWindow().getDecorView().setSystemUiVisibility(0);
        host = new FrameLayout(this);
        host.addView(new RenzoBackgroundView(this), new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        setContentView(host);

        // Enumerate launcher apps and classify their APK SDKs during the intro.
        // Root will sweep all app data in one batch immediately after the root check.
        preloadStartupCatalog();
        showBrandIntro();
    }

    private void showBrandIntro() {
        FrameLayout intro = new FrameLayout(this);
        intro.setBackgroundColor(Color.TRANSPARENT);
        host.addView(intro, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.VERTICAL);
        brand.setGravity(Gravity.CENTER);
        brand.setPadding(dp(18), dp(18), dp(18), dp(18));
        intro.addView(brand, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.drawable.ic_launcher);
        logo.setScaleType(ImageView.ScaleType.FIT_CENTER);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(104), dp(104));
        logoLp.bottomMargin = dp(12);
        brand.addView(logo, logoLp);

        TextView heading = new TextView(this);
        heading.setText("RENZO ID");
        heading.setTextColor(WHITE);
        heading.setTextSize(25);
        heading.setTypeface(Typeface.create("sans-serif-black", Typeface.NORMAL));
        heading.setLetterSpacing(0.15f);
        heading.setGravity(Gravity.CENTER);
        brand.addView(heading);

        TextView sub = new TextView(this);
        sub.setText("IDENTIFIER SCANNER");
        sub.setTextColor(0xFFE0BD4F);
        sub.setTextSize(8.5f);
        sub.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        sub.setLetterSpacing(0.30f);
        sub.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(25));
        brand.addView(sub, subLp);

        View divider = new View(this);
        divider.setBackground(rounded(0x99D4AF37, Color.TRANSPARENT, dp(1)));
        LinearLayout.LayoutParams lineLp = new LinearLayout.LayoutParams(dp(190), dp(1));
        lineLp.topMargin = dp(12);
        brand.addView(divider, lineLp);

        SignatureRevealView signature = new SignatureRevealView(this);
        LinearLayout.LayoutParams signatureLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(76));
        signatureLp.topMargin = dp(10);
        brand.addView(signature, signatureLp);

        intro.setAlpha(0f);
        intro.animate().alpha(1f).setDuration(480).start();
        intro.postDelayed(() -> {
            if (isFinishing() || isDestroyed()) return;
            intro.animate().alpha(0f).setDuration(360).withEndAction(() -> {
                host.removeView(intro);
                showRootGate();
                checkRootFromGate();
            }).start();
        }, 2550);
    }

    private final class SignatureRevealView extends View {
        private final Paint textPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint underlinePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path flourish = new Path();
        private final String signature = "Team_Cashauro#";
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
        startupCatalogTask = appListWorker.submit(() -> {
            List<Item> loaded = queryLauncherApps(previous);
            int total = loaded.size();
            int completed = 0;
            for (Item item : loaded) {
                if (Thread.currentThread().isInterrupted()) {
                    throw new InterruptedException("Startup catalog cancelled");
                }
                if (!item.scanComplete) {
                    List<String> providers;
                    try {
                        providers = SdkScanner.scan(item.sourceDir, item.splitSourceDirs);
                    } catch (RuntimeException error) {
                        providers = Collections.emptyList();
                    }
                    item.detectedProviders = new ArrayList<>(providers);
                    item.scanComplete = true;
                    writeSdkScanCache(item.pkg, item.firstInstallTime,
                            item.lastUpdateTime, providers);
                }
                completed++;
                final int progress = completed;
                runOnUiThread(() -> {
                    if (rootGateVisible && gateStatus != null) {
                        gateStatus.setText("PREPARING APP INDEX  •  "
                                + progress + "/" + total);
                    }
                });
            }
            return loaded;
        });
    }

    private void prepareInitialCatalog(boolean withRoot) {
        if (startupPreparationRunning) return;
        startupPreparationRunning = true;
        rootIndexingInProgress = withRoot;
        if (gateCheckButton != null) {
            gateCheckButton.setEnabled(false);
            gateCheckButton.setText(withRoot ? "INDEXING ALL APPS…" : "PREPARING APPS…");
        }
        if (gateContinueButton != null) gateContinueButton.setVisibility(View.GONE);
        if (gateStatus != null) {
            gateStatus.setText(withRoot
                    ? "SCANNING ALL INSTALLED APPS AND IDS…"
                    : "CLASSIFYING ALL INSTALLED APPS…");
        }

        workers.execute(() -> {
            List<Item> prepared = null;
            try {
                Future<List<Item>> task = startupCatalogTask;
                if (task == null) {
                    Map<String, Item> previous = new HashMap<>();
                    prepared = queryLauncherApps(previous);
                    classifyApps(prepared);
                } else {
                    prepared = task.get();
                }
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
            } catch (Exception error) {
                lastRootDiagnostic = "APP CATALOG FAILED  •  " + error.getClass().getSimpleName();
            }

            boolean rootReady = false;
            if (prepared != null && withRoot && !Thread.currentThread().isInterrupted()) {
                rootReady = indexRootForAllApps(prepared);
            }

            final List<Item> result = prepared;
            final boolean indexed = rootReady;
            runOnUiThread(() -> {
                startupPreparationRunning = false;
                rootIndexingInProgress = false;
                if (isFinishing() || isDestroyed()) return;
                if (!rootGateVisible) return;
                if (result == null) {
                    if (gateStatus != null) gateStatus.setText("APP INDEX FAILED  •  CHECK AGAIN");
                    if (gateCheckButton != null) {
                        gateCheckButton.setEnabled(true);
                        gateCheckButton.setText("RETRY INDEX");
                    }
                    if (gateContinueButton != null) gateContinueButton.setVisibility(View.VISIBLE);
                    return;
                }
                rootGateVisible = false;
                showMainScreen(result, indexed);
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

    private boolean indexRootForAllApps(List<Item> snapshot) {
        List<String> packages = new ArrayList<>();
        for (Item item : snapshot) packages.add(item.pkg);

        // One su process scans all installed package data in a single shell traversal.
        boolean directPass = runRootExtraction(snapshot, packages, "all", false);
        if (!directPass) {
            rootIndexComplete = false;
            return false;
        }

        List<String> deepFallbackPackages = new ArrayList<>();
        for (Item item : snapshot) {
            boolean hasAppsFlyer = item.detectedProviders.contains(Provider.APPSFLYER)
                    || item.rootProviders.contains(Provider.APPSFLYER);
            boolean hasSingular = item.detectedProviders.contains(Provider.SINGULAR)
                    || item.rootProviders.contains(Provider.SINGULAR);
            if ((hasAppsFlyer && needsDeepProviderFallback(item.pkg, Provider.APPSFLYER))
                    || (hasSingular && needsDeepProviderFallback(item.pkg, Provider.SINGULAR))) {
                deepFallbackPackages.add(item.pkg);
            }
        }
        if (!deepFallbackPackages.isEmpty()) {
            runRootExtraction(snapshot, deepFallbackPackages, "all", true);
        }

        rootIndexedPackages.clear();
        rootIndexedPackages.addAll(packages);
        rootIndexComplete = true;
        return true;
    }

    private void showRootGate() {
        rootGateVisible = true;
        appScreenVisible = false;
        host.removeViews(1, Math.max(0, host.getChildCount() - 1));
        LinearLayout gate = new LinearLayout(this);
        gate.setOrientation(LinearLayout.VERTICAL);
        gate.setGravity(Gravity.CENTER);
        gate.setPadding(dp(28), dp(24), dp(28), dp(24));
        host.addView(gate, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        TextView brand = new TextView(this);
        brand.setText("RENZO");
        brand.setTextColor(WHITE);
        brand.setTextSize(38);
        brand.setTypeface(Typeface.create("sans-serif-black", Typeface.NORMAL));
        brand.setLetterSpacing(0.16f);
        brand.setGravity(Gravity.CENTER);
        gate.addView(brand);

        TextView subtitle = new TextView(this);
        subtitle.setText("ROOT ACCESS REQUIRED");
        subtitle.setTextColor(MUTED);
        subtitle.setTextSize(10);
        subtitle.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        subtitle.setLetterSpacing(0.16f);
        subtitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams subLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(34));
        subLp.bottomMargin = dp(24);
        gate.addView(subtitle, subLp);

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
        signature.setText("➤  @RenzoAura");
        signature.setTextColor(MUTED);
        signature.setTextSize(10);
        signature.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams sigLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(44));
        sigLp.topMargin = dp(28);
        gate.addView(signature, sigLp);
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
        showMainScreen(null, false);
    }

    private void showMainScreen(List<Item> preparedItems, boolean rootIndexed) {
        appScreenVisible = true;
        host.removeViews(1, Math.max(0, host.getChildCount() - 1));
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setBackgroundColor(Color.TRANSPARENT);

        page = new LinearLayout(this);
        page.setOrientation(LinearLayout.VERTICAL);
        // Reserve space for the fixed bottom signature so it never covers the app grid.
        page.setPadding(dp(9), dp(7), dp(9), dp(70));
        page.setBackgroundColor(Color.TRANSPARENT);
        scroll.addView(page, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        host.addView(scroll, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        buildHeader();
        buildMetricCards();
        buildUpdateRow();
        buildSelectedInfo();
        buildSingularPanel();
        buildAppGrid();
        buildFooter();

        fetchGaid();
        if (preparedItems == null) {
            refreshInstalledApps();
        } else {
            items.clear();
            items.addAll(preparedItems);
            appCount.setText(items.size() + " APPS");
            rebuildGrid();
            renderSelection();
            loadAppIconsInBackground(preparedItems);
            if (scanStatus != null) {
                scanStatus.setText(rootIndexed
                        ? "ALL APPS ROOT-INDEXED  •  IDS READY"
                        : "ALL APPS SDK-INDEXED  •  ROOT UNAVAILABLE");
            }
        }
        if (state.getBoolean(ROOT_VERIFIED, false) && TextUtils.isEmpty(gaidValue)) {
            fetchGaidFromRoot();
        }
    }

    private void buildHeader() {
        LinearLayout brand = new LinearLayout(this);
        brand.setOrientation(LinearLayout.VERTICAL);
        brand.setGravity(Gravity.CENTER);
        brand.setPadding(0, dp(4), 0, dp(8));

        CrownMarkView crown = new CrownMarkView(this);
        LinearLayout.LayoutParams crownLp = new LinearLayout.LayoutParams(dp(48), dp(25));
        crownLp.bottomMargin = dp(-1);
        brand.addView(crown, crownLp);

        TextView title = new TextView(this);
        title.setText("RENZO");
        title.setTextColor(WHITE);
        title.setTextSize(31);
        title.setTypeface(Typeface.create("sans-serif-black", Typeface.NORMAL));
        title.setLetterSpacing(0.12f);
        title.setGravity(Gravity.CENTER);
        brand.addView(title);

        TextView sub = new TextView(this);
        sub.setText("ID SCANNER");
        sub.setTextColor(WHITE);
        sub.setTextSize(9);
        sub.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        sub.setLetterSpacing(0.36f);
        sub.setGravity(Gravity.CENTER);
        brand.addView(sub);

        View line = new View(this);
        line.setBackground(rounded(0x887A622D, Color.TRANSPARENT, dp(1)));
        LinearLayout.LayoutParams lineLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        lineLp.leftMargin = dp(34);
        lineLp.rightMargin = dp(34);
        lineLp.topMargin = dp(8);
        brand.addView(line, lineLp);
        page.addView(brand);
    }

    private void buildMetricCards() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);

        metricsRow = new LinearLayout(this);
        metricsRow.setOrientation(LinearLayout.HORIZONTAL);
        metricsRow.setGravity(Gravity.CENTER_VERTICAL);
        metricsRow.setPadding(0, dp(5), 0, dp(4));

        gaidCard = createMetricCard("01  GAID", "READING DEVICE ID", v -> copyGaid());
        providerCard = createMetricCard("02  APPS ID ****", "SELECT AN APP", v -> copyProviderId());
        fullExportCard = createMetricCard("FULL EXPORT", "SELECT AN APP", v -> copyFullExport());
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

        TextView heading = new TextView(this);
        heading.setText(headingText);
        heading.setTextColor(WHITE);
        heading.setTextSize(10.5f);
        heading.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        heading.setSingleLine(true);
        heading.setEllipsize(TextUtils.TruncateAt.END);
        box.addView(heading, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        TextView value = new TextView(this);
        value.setText(valueText);
        value.setTextColor(PANEL_TEXT);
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
        LinearLayout row = new LinearLayout(this);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0, dp(6), 0, dp(4));

        scanStatus = new TextView(this);
        scanStatus.setText("SDK DETECTION  •  ROOT OPTIONAL");
        scanStatus.setTextColor(MUTED);
        scanStatus.setTextSize(10.5f);
        scanStatus.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        scanStatus.setSingleLine(true);
        scanStatus.setEllipsize(TextUtils.TruncateAt.END);
        row.addView(scanStatus, new LinearLayout.LayoutParams(0, dp(38), 1f));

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
        updateAppsButton.setTextSize(10.5f);
        updateAppsButton.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        updateAppsButton.setGravity(Gravity.CENTER);
        updateAppsButton.setPadding(dp(12), 0, dp(12), 0);
        updateAppsButton.setBackground(glassDrawable(true));
        updateAppsButton.setElevation(dp(3));
        updateAppsButton.setClickable(true);
        updateAppsButton.setFocusable(true);
        // This control has one job only: refresh the launcher app/game list.
        // It deliberately never disables, fetches GAID, scans SDKs, or runs root extraction.
        updateAppsButton.setOnClickListener(v -> refreshInstalledApps());
        row.addView(updateAppsButton, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(38)));
        page.addView(row);

        appCount = new TextView(this);
        appCount.setText("0 APPS");
        appCount.setTextColor(MUTED);
        appCount.setTextSize(10);
        appCount.setGravity(Gravity.RIGHT | Gravity.CENTER_VERTICAL);
        page.addView(appCount, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(17)));
    }

    private void buildSelectedInfo() {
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
        page.addView(selectedAppText, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(34)));

        providerSelectorRow = new LinearLayout(this);
        providerSelectorRow.setOrientation(LinearLayout.HORIZONTAL);
        providerSelectorRow.setGravity(Gravity.CENTER);
        providerSelectorRow.setVisibility(View.GONE);
        providerSelectorRow.setPadding(0, dp(4), 0, dp(2));
        page.addView(providerSelectorRow, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
    }

    private void buildSingularPanel() {
        singularPanel = new LinearLayout(this);
        singularPanel.setOrientation(LinearLayout.HORIZONTAL);
        singularPanel.setVisibility(View.GONE);
        singularPanel.setPadding(0, dp(4), 0, dp(3));
        singularInstallValue = addSingularCopyCard(singularPanel, "INSTALL ID", "NOT FOUND", true);
        singularSdidValue = addSingularCopyCard(singularPanel, "SDID", "NOT FOUND", false);
        page.addView(singularPanel);
    }

    private TextView addSingularCopyCard(LinearLayout row, String title, String initial,
                                         boolean installId) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(8), dp(6), dp(8), dp(6));
        box.setGravity(Gravity.CENTER_VERTICAL);
        box.setBackground(glassDrawable(false));
        box.setClickable(true);
        box.setFocusable(true);
        box.setOnClickListener(v -> {
            if (installId) copyValue("Install ID", selectedSingularInstallId,
                    "Singular Install ID not found in this app's local data");
            else copyValue("SDID", selectedSingularSdid,
                    "Singular SDID not found in this app's local data");
        });
        TextView label = new TextView(this);
        label.setText(title);
        label.setTextColor(WHITE);
        label.setTextSize(10.5f);
        label.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        box.addView(label);
        TextView value = new TextView(this);
        value.setText(initial);
        value.setTextColor(PANEL_TEXT);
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
        footer.setPadding(dp(15), dp(6), dp(19), dp(6));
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
        handle.setTextColor(WHITE);
        handle.setTextSize(12.5f);
        handle.setTypeface(Typeface.create("sans-serif-bold", Typeface.NORMAL));
        handle.setLetterSpacing(0.035f);
        handle.setShadowLayer(dp(5), 0, 0, 0x443F351D);
        identity.addView(handle);
        footer.addView(identity);

        FrameLayout.LayoutParams footerParams = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(48),
                Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        footerParams.bottomMargin = dp(7);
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
            plane.setColor(0xFF090A0D);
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

    private void fetchGaid() {
        workers.execute(() -> {
            String id = null;
            try {
                com.google.android.gms.ads.identifier.AdvertisingIdClient.Info info =
                        com.google.android.gms.ads.identifier.AdvertisingIdClient
                                .getAdvertisingIdInfo(getApplicationContext());
                String fetched = info == null ? null : info.getId();
                if (!TextUtils.isEmpty(fetched)
                        && !"00000000-0000-0000-0000-000000000000".equals(fetched)) {
                    id = fetched;
                }
            } catch (Exception ignored) {
                // Google Play services may be missing or the user may have disabled the ad ID.
            }
            final String result = id;
            runOnUiThread(() -> {
                if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                // A failed Play Services read must not erase a GAID already recovered via Root.
                if (!TextUtils.isEmpty(result)) gaidValue = result;
                gaidCard.value.setText(gaidValue == null ? "NOT AVAILABLE" : gaidValue);
                gaidCard.value.setTextColor(gaidValue == null ? MUTED : 0xFFD4AF37);
                renderSelection();
            });
        });
    }

    private void refreshInstalledApps() {
        if (!appScreenVisible) return;
        if (appListRefreshRunning) {
            // Coalesce rapid taps into one more refresh instead of dropping the user's request.
            appListRefreshQueued = true;
            return;
        }

        // UPDATE APPS supersedes any one-game extraction so it cannot run beside
        // the new all-app root sweep.
        selectionGeneration++;
        Future<?> previousSelection = activeSelectionTask;
        if (previousSelection != null) previousSelection.cancel(true);
        activeSelectionTask = null;

        appListRefreshRunning = true;
        if (updateAppsButton != null) {
            updateAppsButton.setEnabled(true);
            updateAppsButton.setAlpha(1f);
            updateAppsButton.setText("⟳  UPDATE APPS");
        }
        if (scanStatus != null) scanStatus.setText("REFRESHING APP LIST…");

        // Snapshot existing tiles on the UI thread. Existing icons and SDK findings are reused.
        Map<String, Item> previous = new HashMap<>();
        for (Item item : items) previous.put(item.pkg, item);

        appListWorker.execute(() -> {
            List<Item> loaded;
            try {
                loaded = queryLauncherApps(previous);
            } catch (RuntimeException error) {
                loaded = null;
            }
            final List<Item> result = loaded;
            runOnUiThread(() -> {
                if (!appScreenVisible || isFinishing() || isDestroyed()) {
                    appListRefreshRunning = false;
                    return;
                }
                if (result != null) {
                    String selectedPackage = selectedItem == null ? null : selectedItem.pkg;
                    items.clear();
                    items.addAll(result);
                    selectedItem = selectedPackage == null ? null : findItem(selectedPackage);
                    if (selectedItem == null) selectedProvider = null;
                    appCount.setText(items.size() + " APPS");
                    rebuildGrid();
                    renderSelection();
                    // Classify every launcher app in the background immediately after the
                    // list appears; users should not have to tap each tile to discover its SDK.
                    scanProvidersForAllApps(new ArrayList<>(items));
                    if (scanStatus != null) scanStatus.setText("APP LIST READY  •  DETECTING SDKs");
                } else if (scanStatus != null) {
                    scanStatus.setText("APP LIST UPDATE FAILED  •  TRY AGAIN");
                }

                appListRefreshRunning = false;
                if (appListRefreshQueued) {
                    appListRefreshQueued = false;
                    refreshInstalledApps();
                }
            });
            if (result != null) loadAppIconsInBackground(result);
        });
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
                        || !TextUtils.isEmpty(categoryAndProvider(current)) ? 1f : 0.72f);
            });
        }
    }

    private void checkRootAccess() {
        if (rootCheckInProgress || checkRootButton == null) return;
        rootCheckInProgress = true;
        checkRootButton.setEnabled(false);
        checkRootButton.setText("CHECKING…");
        scanStatus.setText("CHECKING ROOT ACCESS");

        workers.execute(() -> {
            boolean hasRoot = RootAttributionScanner.checkRoot();
            runOnUiThread(() -> {
                rootCheckInProgress = false;
                if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                checkRootButton.setEnabled(true);
                if (hasRoot) {
                    state.edit().putBoolean(ROOT_VERIFIED, true).apply();
                    checkRootButton.setVisibility(View.GONE);
                    scanStatus.setText("ROOT READY  •  SELECT AN APP TO SCAN");
                    // A newly granted Root permission triggers a single batch sweep
                    // for every installed app, not a scan of only the currently selected tile.
                    scanProvidersForAllApps(new ArrayList<>(items));
                } else {
                    state.edit().putBoolean(ROOT_VERIFIED, false).apply();
                    checkRootButton.setVisibility(View.VISIBLE);
                    checkRootButton.setText("CHECK AGAIN");
                    scanStatus.setText("ROOT NOT AVAILABLE  •  SDK MODE ACTIVE");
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
                    // A changed APK can ship a different attribution SDK. Discard cached
                    // provider records from the previous installation version so the UI
                    // cannot keep showing the old SDK after UPDATE APPS.
                    if (old != null) {
                        store.clearRootProviders(pkg);
                        store.clearProviderRecords(pkg);
                    }
                    List<String> cachedProviders = readSdkScanCache(pkg, item.firstInstallTime, packageUpdateTime);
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
        final boolean withRoot = state.getBoolean(ROOT_VERIFIED, false);
        rootIndexComplete = false;
        rootIndexedPackages.clear();
        rootIndexingInProgress = withRoot;
        if (withRoot && scanStatus != null) {
            scanStatus.setText("INDEXING ALL APP IDS  •  PLEASE WAIT");
        }

        workers.execute(() -> {
            boolean completed = false;
            try {
                for (Item item : snapshot) {
                    if (Thread.currentThread().isInterrupted()) return;
                    // APK metadata is stable until update/reinstall; do not repeat its DEX scan.
                    if (item.scanComplete) continue;
                    List<String> scanResult;
                    try {
                        scanResult = SdkScanner.scan(item.sourceDir, item.splitSourceDirs);
                    } catch (RuntimeException error) {
                        scanResult = Collections.emptyList();
                    }
                    final List<String> foundProviders = scanResult;
                    item.detectedProviders = new ArrayList<>(foundProviders);
                    item.scanComplete = true;
                    writeSdkScanCache(item.pkg, item.firstInstallTime, item.lastUpdateTime, foundProviders);
                    runOnUiThread(() -> {
                        if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                        Item current = findItem(item.pkg);
                        if (current == null || current.lastUpdateTime != item.lastUpdateTime) return;
                        current.detectedProviders = new ArrayList<>(foundProviders);
                        current.scanComplete = true;
                        applyTileVisual(item.pkg, selectedItem != null
                                && item.pkg.equals(selectedItem.pkg));
                    });
                }

                if (withRoot && !Thread.currentThread().isInterrupted()) {
                    runOnUiThread(() -> {
                        if (appScreenVisible && scanStatus != null) {
                            scanStatus.setText("ROOT SWEEP  •  SCANNING ALL INSTALLED APPS");
                        }
                    });
                    completed = indexRootForAllApps(snapshot);
                } else {
                    completed = true;
                }
            } finally {
                rootIndexingInProgress = false;
                final boolean rootReady = completed && withRoot && rootIndexComplete;
                runOnUiThread(() -> {
                    if (!appScreenVisible || isFinishing() || isDestroyed()) return;
                    for (Item item : snapshot) {
                        applyTileVisual(item.pkg, selectedItem != null
                                && item.pkg.equals(selectedItem.pkg));
                    }
                    if (selectedItem != null) renderSelection();
                    if (!TextUtils.isEmpty(gaidValue)) {
                        gaidCard.value.setText(gaidValue);
                        gaidCard.value.setTextColor(0xFFD4AF37);
                    }
                    if (scanStatus != null) {
                        scanStatus.setText(withRoot
                                ? (rootReady ? "ALL APPS INDEXED  •  IDS READY"
                                : "ROOT INDEX FAILED  •  " + lastRootDiagnostic)
                                : "APP LIST READY  •  SDK DETECTION COMPLETE");
                    }
                });
            }
        });
    }

    /** A list refresh never calls this method. Every app tap requests a fresh ID read. */
    private void startSelectedAppScan(Item item, long requestId) {
        if (item == null || !appScreenVisible) return;

        // Cancel any older one-game task before deciding whether this selection has
        // already been covered by the all-app startup/update sweep.
        Future<?> previousTask = activeSelectionTask;
        if (previousTask != null) previousTask.cancel(true);
        activeSelectionTask = null;

        // The launch/update sweep has already read this package's IDs. Selection is
        // now presentation-only: never start another su process or re-open the APK.
        if (rootIndexComplete && rootIndexedPackages.contains(item.pkg)) {
            activeSelectionTask = null;
            runOnUiThread(() -> {
                if (requestId != selectionGeneration || !appScreenVisible
                        || isFinishing() || isDestroyed()) return;
                renderSelection();
                updateTileVisuals();
                String record = selectedProvider == null ? null
                        : store.get(item.pkg, selectedProvider);
                scanStatus.setText(hasExtractedIdentifier(selectedProvider, record)
                        ? "PRE-SCANNED IDS READY  •  " + Provider.displayName(selectedProvider).toUpperCase()
                        : "APP INDEXED  •  NO STORED ID FOUND");
            });
            return;
        }

        final String packageName = item.pkg;
        final String sourceDir = item.sourceDir;
        final String[] splitDirs = item.splitSourceDirs == null
                ? null : item.splitSourceDirs.clone();
        final boolean rootWasVerified = state.getBoolean(ROOT_VERIFIED, false);
        final String providerForRootScan = selectedProvider;
        final boolean dexAlreadyScanned = item.scanComplete;
        final List<String> cachedDetection = new ArrayList<>(item.detectedProviders);

        activeSelectionTask = selectionWorker.submit(() -> {
            if (requestId != selectionGeneration || Thread.currentThread().isInterrupted()) return;

            List<String> detected;
            try {
                // APK signatures are stable until the app is updated; private IDs are not.
                detected = dexAlreadyScanned
                        ? cachedDetection : SdkScanner.scan(sourceDir, splitDirs);
            } catch (RuntimeException error) {
                detected = Collections.emptyList();
            }
            if (requestId != selectionGeneration || Thread.currentThread().isInterrupted()) return;
            writeSdkScanCache(packageName, item.firstInstallTime, item.lastUpdateTime, detected);

            // Publish provider detection as soon as the APK scan finishes. Do not make
            // the user wait for the slower private-data/root read just to switch layouts.
            final List<String> detectedNow = new ArrayList<>(detected);
            runOnUiThread(() -> {
                if (requestId != selectionGeneration || !appScreenVisible
                        || isFinishing() || isDestroyed()) return;
                Item current = findItem(packageName);
                if (current == null) return;
                current.detectedProviders = detectedNow;
                current.scanComplete = true;
                if (!selectedProviderManuallyChosen) selectedProvider = preferredProvider(current);
                renderSelection();
                updateTileVisuals();
            });

            boolean rootScanSucceeded = false;
            boolean rootScanAttempted = false;
            boolean providerChoiceRequired = false;
            String providerToRead = providerForRootScan;
            if (TextUtils.isEmpty(providerToRead)) {
                providerToRead = ProviderResolver.preferred(detected,
                        store.getRootProviders(packageName), store.getForPackage(packageName));
            }
            // Do not launch an expensive "scan every SDK" pass when APK detection has
            // already shown multiple providers. Let the user choose one; the chip click
            // starts a targeted scan for that provider.
            providerChoiceRequired = TextUtils.isEmpty(providerToRead) && detected.size() > 1;

            if (rootWasVerified && !providerChoiceRequired) {
                rootScanAttempted = true;
                Item scanTarget = new Item();
                scanTarget.pkg = packageName;
                List<String> packagesToRead = Provider.ADJUST.equals(providerToRead)
                        ? Collections.emptyList() : Collections.singletonList(packageName);
                String scanProvider = TextUtils.isEmpty(providerToRead) ? "all" : providerToRead;

                // Pass 1: exact SDK preference paths only. This should be the normal fast path.
                rootScanSucceeded = runRootExtraction(
                        Collections.singletonList(scanTarget), packagesToRead, scanProvider, false);

                // Pass 2: only search files/, no_backup/, Singular event DBs and WebView/cache
                // when the exact preference paths did not provide every required field.
                if (rootScanSucceeded && needsDeepProviderFallback(packageName, scanProvider)) {
                    runOnUiThread(() -> {
                        if (requestId == selectionGeneration && scanStatus != null) {
                            scanStatus.setText("DIRECT PATHS CHECKED  •  SEARCHING FALLBACK FILES");
                        }
                    });
                    boolean quickSucceeded = rootScanSucceeded;
                    boolean deepSucceeded = runRootExtraction(
                            Collections.singletonList(scanTarget), packagesToRead, scanProvider, true);
                    rootScanSucceeded = deepSucceeded || quickSucceeded;
                    if (!deepSucceeded && quickSucceeded) {
                        lastRootDiagnostic = "QUICK IDS KEPT  •  DEEP FALLBACK TIMED OUT";
                    }
                }
            }

            final List<String> detectedResult = detected;
            final boolean rootAttemptedResult = rootScanAttempted;
            final boolean rootSucceededResult = rootScanSucceeded;
            final boolean providerChoiceRequiredResult = providerChoiceRequired;
            runOnUiThread(() -> {
                if (requestId != selectionGeneration || Thread.currentThread().isInterrupted()
                        || !appScreenVisible || isFinishing() || isDestroyed()) return;

                Item current = findItem(packageName);
                if (current != null) {
                    current.detectedProviders = detectedResult;
                    current.rootProviders = store.getRootProviders(packageName);
                    current.scanComplete = true;
                    selectedItem = current;
                    if (!selectedProviderManuallyChosen
                            || !availableProviders(current).contains(selectedProvider)) {
                        selectedProvider = preferredProvider(current);
                    }
                    renderSelection();
                    updateTileVisuals();
                }
                if (!TextUtils.isEmpty(gaidValue)) {
                    gaidCard.value.setText(gaidValue);
                    gaidCard.value.setTextColor(0xFFD4AF37);
                    renderSelection();
                }

                if (!rootAttemptedResult && providerChoiceRequiredResult) {
                    scanStatus.setText("MULTIPLE SDKs DETECTED  •  CHOOSE A PROVIDER TO SCAN");
                } else if (!rootAttemptedResult) {
                    scanStatus.setText("ROOT NOT VERIFIED  •  TAP CHECK AGAIN TO READ APP DATA");
                } else if (!rootSucceededResult) {
                    scanStatus.setText("ROOT READ FAILED  •  " + lastRootDiagnostic);
                } else if (current != null && selectedProvider != null) {
                    String raw = store.get(packageName, selectedProvider);
                    boolean hasId = hasExtractedIdentifier(selectedProvider, raw);
                    String providerName = Provider.displayName(selectedProvider).toUpperCase();
                    if (!hasId) {
                        scanStatus.setText(lastRootDiagnostic);
                    } else {
                        scanStatus.setText("IDS REFRESHED  •  " + providerName);
                    }
                } else if (current != null && !detectedResult.isEmpty()) {
                    scanStatus.setText(lastRootDiagnostic + "  •  SDK DETECTED");
                } else {
                    scanStatus.setText(lastRootDiagnostic);
                }
            });
        });
    }

    private boolean needsDeepProviderFallback(String packageName, String provider) {
        if (Provider.APPSFLYER.equals(provider)) {
            String record = store.get(packageName, Provider.APPSFLYER);
            return SelectionExport.appsFlyerId(record) == null
                    || SelectionExport.androidId(record) == null
                    || SelectionExport.userAgent(record) == null;
        }
        if (Provider.SINGULAR.equals(provider)) {
            String record = store.get(packageName, Provider.SINGULAR);
            return SelectionExport.singularSdid(record) == null
                    || SelectionExport.singularInstallId(record) == null;
        }
        return false;
    }

    private boolean hasExtractedIdentifier(String provider, String record) {
        if (Provider.APPSFLYER.equals(provider)) {
            return SelectionExport.appsFlyerId(record) != null;
        }
        if (Provider.SINGULAR.equals(provider)) {
            return SelectionExport.singularSdid(record) != null
                    || SelectionExport.singularInstallId(record) != null;
        }
        if (Provider.ADJUST.equals(provider)) {
            return SelectionExport.adjustId(record) != null;
        }
        return false;
    }

    private String preferredProvider(Item item) {
        if (item == null) return null;
        String savedPrimary = state.getString("primary_provider::" + item.pkg, null);
        Map<String, String> records = store.getForPackage(item.pkg);
        if (Provider.isSupported(savedPrimary)
                && (item.detectedProviders.contains(savedPrimary)
                || item.rootProviders.contains(savedPrimary)
                || records.containsKey(savedPrimary))) {
            return savedPrimary;
        }
        return ProviderResolver.preferred(item.detectedProviders, item.rootProviders, records);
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
        try {
            RootAttributionScanner.Report report =
                    RootAttributionScanner.scan(packages, onlyProvider, deepScan);
            lastRootScannedPackages = report.scannedPackages;
            lastRootRecordCount = 0;
            for (Map<String, String> records : report.recordsByPackage.values()) {
                lastRootRecordCount += records.size();
            }
            if (!TextUtils.isEmpty(report.deviceGaid)) {
                gaidValue = report.deviceGaid;
            }
            if (!report.rootAvailable) {
                lastRootDiagnostic = TextUtils.isEmpty(report.diagnostic)
                        ? "ROOT PERMISSION DENIED OR SHELL FAILED" : report.diagnostic.toUpperCase();
                return false;
            }
            if (report.scannedPackages == 0 && !TextUtils.isEmpty(report.deviceGaid)) {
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

            // Refresh provider-detection markers, but retain the last valid ID record
            // when this best-effort read cannot find a replacement. A new record overwrites it.
            for (String pkg : packages) store.clearRootProviders(pkg);
            for (Map.Entry<String, Set<String>> entry : report.providersByPackage.entrySet()) {
                Item item = findInList(loaded, entry.getKey());
                if (item != null) item.rootProviders = new ArrayList<>(entry.getValue());
                for (String provider : entry.getValue()) store.markRootProvider(entry.getKey(), provider);
            }
            for (Map.Entry<String, Map<String, String>> appEntry : report.recordsByPackage.entrySet()) {
                for (Map.Entry<String, String> record : appEntry.getValue().entrySet()) {
                    store.save(appEntry.getKey(), record.getKey(), record.getValue());
                }
            }
            return true;
        } catch (IOException | SecurityException e) {
            lastRootDiagnostic = "ROOT COMMAND ERROR  •  " + e.getClass().getSimpleName().toUpperCase();
            return false;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            lastRootDiagnostic = "ROOT SCAN CANCELLED";
            return false;
        }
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
        for (int index = 0; index < items.size(); index++) {
            Item item = items.get(index);
            LinearLayout tile = new LinearLayout(this);
            tile.setOrientation(LinearLayout.VERTICAL);
            tile.setGravity(Gravity.CENTER);
            tile.setPadding(dp(4), dp(6), dp(4), dp(5));
            boolean selected = selectedItem != null && selectedItem.pkg.equals(item.pkg);
            boolean hasProvider = !TextUtils.isEmpty(categoryAndProvider(item));
            tile.setBackground(selected ? selectedTileDrawable()
                    : (hasProvider ? glassDrawable(false) : inactiveTileDrawable()));
            tile.setElevation(dp(selected ? 9 : 1));
            tile.setTranslationZ(dp(selected ? 5 : 0));
            tile.setClickable(true);
            tile.setFocusable(true);
            tile.setOnClickListener(v -> onAppTap(item));

            TextView selectionMark = new TextView(this);
            selectionMark.setText(selected ? "✓ SELECTED" : "");
            selectionMark.setTextColor(0xFFE0BD4F);
            selectionMark.setTextSize(9.5f);
            selectionMark.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            selectionMark.setGravity(Gravity.CENTER);
            tile.addView(selectionMark, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(14)));

            ImageView icon = new ImageView(this);
            icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
            icon.setImageDrawable(item.icon);
            icon.setContentDescription(item.label);
            icon.setAlpha(selected || hasProvider ? 1f : 0.54f);
            LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(46), dp(46));
            iconLp.bottomMargin = dp(4);
            tile.addView(icon, iconLp);

            TextView name = new TextView(this);
            name.setText(item.label);
            name.setTextColor(selected ? 0xFFFFD86B
                    : (hasProvider ? 0xFFE7EAF0 : 0xFF77808B));
            name.setTextSize(12.2f);
            name.setTypeface(Typeface.create("sans-serif-medium", Typeface.NORMAL));
            name.setGravity(Gravity.CENTER);
            name.setMaxLines(2);
            name.setEllipsize(TextUtils.TruncateAt.END);
            tile.addView(name, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(32)));

            TextView kind = new TextView(this);
            String providerLabel = categoryAndProvider(item);
            kind.setText(providerLabel);
            kind.setVisibility(TextUtils.isEmpty(providerLabel) ? View.GONE : View.VISIBLE);
            kind.setTextColor(selected ? 0xFFFFD86B : 0xFFC5A64B);
            kind.setTextSize(10.2f);
            kind.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            kind.setGravity(Gravity.CENTER);
            kind.setSingleLine(true);
            kind.setEllipsize(TextUtils.TruncateAt.END);
            tile.addView(kind, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(15)));

            GridLayout.LayoutParams lp = new GridLayout.LayoutParams(
                    GridLayout.spec(index / 4), GridLayout.spec(index % 4, GridLayout.FILL, 1f));
            lp.width = 0;
            lp.height = dp(128);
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
        tile.setScaleX(0.96f);
        tile.setScaleY(0.96f);
        tile.animate().scaleX(1f).scaleY(1f).setDuration(170).start();
    }

    private void updateTileVisuals() {
        if (lastVisualSelectionPackage != null) {
            applyTileVisual(lastVisualSelectionPackage, false);
        }
        String current = selectedItem == null ? null : selectedItem.pkg;
        if (current != null) applyTileVisual(current, true);
        lastVisualSelectionPackage = current;
    }

    private void applyTileVisual(String packageName, boolean selected) {
        AppTile tile = appTiles.get(packageName);
        Item item = findItem(packageName);
        if (tile == null || item == null) return;
        String providerLabel = categoryAndProvider(item);
        boolean hasProvider = !TextUtils.isEmpty(providerLabel);
        tile.root.setBackground(selected ? selectedTileDrawable()
                : (hasProvider ? glassDrawable(false) : inactiveTileDrawable()));
        tile.root.setElevation(dp(selected ? 9 : 1));
        tile.root.setTranslationZ(dp(selected ? 5 : 0));
        tile.selectedMark.setText(selected ? "● SELECTED" : "");
        tile.name.setTextColor(selected ? 0xFFFFD86B
                : (hasProvider ? 0xFFE7EAF0 : 0xFF77808B));
        tile.icon.setAlpha(selected || hasProvider ? 1f : 0.54f);
        tile.provider.setText(providerLabel);
        tile.provider.setVisibility(TextUtils.isEmpty(providerLabel) ? View.GONE : View.VISIBLE);
        tile.provider.setTextColor(selected ? 0xFFFFD86B : 0xFFC5A64B);
    }

    private String categoryAndProvider(Item item) {
        List<String> providers = availableProviders(item);
        if (providers.isEmpty()) return "";

        // If the user explicitly chose an SDK for this selected game, show that SDK
        // first on its tile too. Otherwise prefer the provider with readable IDs/root evidence.
        String primary = null;
        if (selectedItem != null && selectedItem.pkg.equals(item.pkg)
                && selectedProviderManuallyChosen
                && providers.contains(selectedProvider)) {
            primary = selectedProvider;
        } else {
            primary = preferredProvider(item);
        }

        List<String> ordered = new ArrayList<>();
        if (primary != null && providers.contains(primary)) ordered.add(primary);
        for (String provider : providers) {
            if (!ordered.contains(provider)) ordered.add(provider);
        }

        StringBuilder labels = new StringBuilder();
        for (String provider : ordered) {
            if (labels.length() > 0) labels.append(" + ");
            labels.append(Provider.displayName(provider));
        }
        return labels.toString();
    }

    private List<String> availableProviders(Item item) {
        List<String> providers = new ArrayList<>();
        Map<String, String> records = store.getForPackage(item.pkg);
        for (String provider : Provider.ORDERED) {
            if (item.detectedProviders.contains(provider) || item.rootProviders.contains(provider)
                    || records.containsKey(provider)) providers.add(provider);
        }
        return providers;
    }

    private void onAppTap(Item item) {
        if (item == null || !appScreenVisible) return;
        if (appListRefreshRunning || rootIndexingInProgress) {
            if (scanStatus != null) scanStatus.setText("INDEXING ALL APPS  •  READY SOON");
            return;
        }
        String previousPackage = selectedItem == null ? null : selectedItem.pkg;
        String previousProvider = selectedProvider;
        boolean previousManualChoice = selectedProviderManuallyChosen;
        Item current = findItem(item.pkg);
        selectedItem = current == null ? item : current;

        // Re-tapping the same app is a fresh ID read, not a request to reset the
        // provider the user explicitly chose for an app that bundles multiple SDKs.
        boolean keepManualChoice = item.pkg.equals(previousPackage) && previousManualChoice
                && availableProviders(selectedItem).contains(previousProvider);
        selectedProviderManuallyChosen = keepManualChoice;
        selectedProvider = keepManualChoice ? previousProvider : preferredProvider(selectedItem);
        long requestId = ++selectionGeneration;

        // Switch provider layout and clear old IDs immediately in the same UI frame.
        renderSelectionLoading();
        updateTileVisuals();
        animateSelectedTile();
        startSelectedAppScan(selectedItem, requestId);
    }

    private void renderSelectionLoading() {
        if (providerCard == null || selectedAppText == null || selectedItem == null) return;

        // Keep any already-known IDs visible immediately. A fresh read runs in the
        // background and replaces these values only when newer data is actually found.
        renderSelection();
        if (selectedProvider != null) {
            providerCard.value.setTextColor(0xFFFFD86B);
            fullExportCard.value.setTextColor(0xFFFFD86B);
            if (Provider.APPSFLYER.equals(selectedProvider)) {
                if (TextUtils.isEmpty(selectedProviderId)) providerCard.value.setText("REFRESHING…");
                if (TextUtils.isEmpty(selectedFullExport)) fullExportCard.value.setText("CHECKING FULL EXPORT…");
            } else if (Provider.SINGULAR.equals(selectedProvider)) {
                if (TextUtils.isEmpty(selectedSingularInstallId)) singularInstallValue.setText("REFRESHING…");
                if (TextUtils.isEmpty(selectedSingularSdid)) singularSdidValue.setText("REFRESHING…");
            } else if (Provider.ADJUST.equals(selectedProvider)
                    && TextUtils.isEmpty(selectedGaidValue)) {
                adjustGaidCard.value.setText("READING GAID…");
            }
        }

        selectedAppText.setText(selectedItem.label + "  •  "
                + (selectedProvider == null ? "SCANNING SDK" :
                Provider.displayName(selectedProvider).toUpperCase() + " • UPDATING"));
        selectedAppText.setTextColor(0xFFFFD86B);
        if (scanStatus != null) {
            scanStatus.setText("REFRESHING IDS  •  " + selectedItem.label);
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
            chip.setTextColor(selected ? 0xFFFFD86B : 0xFFCAD0D8);
            chip.setTextSize(9.5f);
            chip.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
            chip.setGravity(Gravity.CENTER);
            chip.setPadding(dp(12), dp(7), dp(12), dp(7));
            GradientDrawable shape = new GradientDrawable();
            shape.setColor(selected ? 0xFF282113 : 0xFF101318);
            shape.setCornerRadius(dp(12));
            shape.setStroke(dp(selected ? 2 : 1),
                    selected ? 0xFFE0BD4F : 0xFF343943);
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

                // Choosing an SDK is also an extraction action: run that provider now,
                // rather than merely changing the visible card and leaving stale IDs.
                if (selectedItem != null) {
                    long requestId = ++selectionGeneration;
                    renderSelectionLoading();
                    startSelectedAppScan(selectedItem, requestId);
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

        // Reset all provider layouts before rendering the newly selected provider.
        // Without this, Adjust's one-card layout remains visible after switching back.
        metricsRow.setVisibility(View.VISIBLE);
        adjustGaidCard.root.setVisibility(View.GONE);
        singularPanel.setVisibility(View.GONE);

        selectedProviderId = null;
        selectedFullExport = null;
        selectedSingularInstallId = null;
        selectedSingularSdid = null;
        singularPanel.setVisibility(View.GONE);
        selectedGaidValue = gaidValue;
        gaidCard.value.setText(selectedGaidValue == null ? "NOT AVAILABLE" : selectedGaidValue);
        gaidCard.value.setTextColor(selectedGaidValue == null ? MUTED : 0xFFD4AF37);

        if (selectedItem == null) {
            metricsRow.setVisibility(View.VISIBLE);
            adjustGaidCard.root.setVisibility(View.GONE);
            if (providerSelectorRow != null) providerSelectorRow.setVisibility(View.GONE);
            providerCard.heading.setText("02  APPS ID ****");
            providerCard.value.setText("SELECT AN APP");
            providerCard.value.setTextColor(MUTED);
            fullExportCard.value.setText("SELECT AN APP");
            fullExportCard.value.setTextColor(MUTED);
            selectedAppText.setText("TAP AN APP TO VIEW ITS ATTRIBUTION ID");
            selectedAppText.setTextColor(MUTED);
            return;
        }

        List<String> available = availableProviders(selectedItem);
        if (selectedProvider == null || !available.contains(selectedProvider)) {
            selectedProvider = available.size() == 1 ? available.get(0) : null;
        }
        renderProviderSelector(available);
        if (selectedProvider == null) {
            metricsRow.setVisibility(View.VISIBLE);
            adjustGaidCard.root.setVisibility(View.GONE);
            boolean ambiguous = available.size() > 1;
            providerCard.heading.setText(ambiguous ? "02  SELECT SDK" : "02  APPS ID ****");
            providerCard.value.setText(ambiguous ? "CHOOSE PROVIDER BELOW" : "NO PROVIDER FOUND");
            providerCard.value.setTextColor(MUTED);
            fullExportCard.value.setText(ambiguous ? "SELECT PROVIDER" : "NO DATA FOUND");
            fullExportCard.value.setTextColor(MUTED);
            selectedAppText.setText(selectedItem.label + (ambiguous
                    ? "  •  MULTIPLE SDKs DETECTED" : "  •  NO ATTRIBUTION SDK DETECTED"));
            selectedAppText.setTextColor(MUTED);
            singularPanel.setVisibility(View.GONE);
            return;
        }

        String raw = store.get(selectedItem.pkg, selectedProvider);
        String providerName = Provider.displayName(selectedProvider);
        providerCard.heading.setText("02  " + providerName.toUpperCase() + " ID");

        if (Provider.APPSFLYER.equals(selectedProvider)) {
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
                gaidCard.value.setText(appGaid);
                gaidCard.value.setTextColor(0xFFD4AF37);
            }
            selectedFullExport = SelectionExport.buildSingular(gaidValue, raw);
            singularPanel.setVisibility(View.VISIBLE);
            singularInstallValue.setText(TextUtils.isEmpty(selectedSingularInstallId)
                    ? "NOT FOUND" : selectedSingularInstallId);
            singularInstallValue.setTextColor(TextUtils.isEmpty(selectedSingularInstallId)
                    ? MUTED : 0xFFD4AF37);
            singularSdidValue.setText(TextUtils.isEmpty(selectedSingularSdid)
                    ? "NOT FOUND" : selectedSingularSdid);
            singularSdidValue.setTextColor(TextUtils.isEmpty(selectedSingularSdid)
                    ? MUTED : 0xFFD4AF37);
            selectedAppText.setText(selectedItem.label + "  •  SINGULAR");
        } else if (Provider.ADJUST.equals(selectedProvider)) {
            // Adjust mode intentionally exposes only the device advertising identifier.
            metricsRow.setVisibility(View.GONE);
            adjustGaidCard.root.setVisibility(View.VISIBLE);
            adjustGaidCard.heading.setText("GAID  •  ADVERTISING ID");
            adjustGaidCard.value.setText(TextUtils.isEmpty(selectedGaidValue)
                    ? "GAID NOT AVAILABLE" : selectedGaidValue);
            adjustGaidCard.value.setTextColor(TextUtils.isEmpty(selectedGaidValue)
                    ? MUTED : 0xFFD4AF37);
            selectedProviderId = selectedGaidValue;
            selectedFullExport = null;
            selectedAppText.setText(selectedItem.label + "  •  ADJUST");
            selectedAppText.setTextColor(WHITE);
            return;
        } else {
            selectedAppText.setText(selectedItem.label);
        }

        if (!TextUtils.isEmpty(selectedProviderId)) {
            providerCard.value.setText(selectedProviderId);
            providerCard.value.setTextColor(0xFFD4AF37);
        } else {
            providerCard.value.setText(raw == null ? "SDK FOUND • ID NOT FOUND" : "ID NOT FOUND");
            providerCard.value.setTextColor(MUTED);
        }
        if (!TextUtils.isEmpty(selectedFullExport)) {
            fullExportCard.value.setText(compact(selectedFullExport, 36));
            fullExportCard.value.setTextColor(0xFFD4AF37);
            selectedAppText.setTextColor(WHITE);
        } else {
            fullExportCard.value.setText("EXPORT DATA NOT COMPLETE");
            fullExportCard.value.setTextColor(MUTED);
            selectedAppText.setTextColor(MUTED);
        }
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
                    gaidCard.value.setText(gaidValue);
                    gaidCard.value.setTextColor(0xFFD4AF37);
                    renderSelection();
                    if (scanStatus != null && selectedItem == null) {
                        scanStatus.setText("ROOT READY  •  DEVICE GAID READ");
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
        String label = Provider.SINGULAR.equals(selectedProvider)
                ? "GAID|SDID" : Provider.APPSFLYER.equals(selectedProvider)
                ? "GAID|AppsFlyer ID|AID|UA" : "FULL EXPORT";
        copyValue(label, selectedFullExport,
                "Full export is not ready. Check that the required identifiers are available.");
    }

    private void copyValue(String label, String value, String missingMessage) {
        if (TextUtils.isEmpty(value)) {
            Toast.makeText(this, missingMessage, Toast.LENGTH_SHORT).show();
            return;
        }
        ClipboardManager clipboard = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        clipboard.setPrimaryClip(ClipData.newPlainText(label, value));
        Toast.makeText(this, label + " copied", Toast.LENGTH_SHORT).show();
    }

    private Drawable glassDrawable(boolean strong) {
        int[] colors = strong
                ? new int[]{0xFF242019, 0xFF111216, 0xFF191A1F}
                : new int[]{0xFF1D2026, 0xFF0B0D11, 0xFF15181E};
        GradientDrawable surface = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM, colors);
        surface.setCornerRadius(dp(15));
        surface.setStroke(dp(1), strong ? 0xFF8F7130 : 0xFF343943);
        return new RippleDrawable(ColorStateList.valueOf(0x33FFFFFF), surface, null);
    }

    private Drawable selectedTileDrawable() {
        GradientDrawable surface = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF11100B, 0xFF070809, 0xFF12100A});
        surface.setCornerRadius(dp(13));
        surface.setStroke(dp(2), 0xFFE0BD4F);
        return new RippleDrawable(ColorStateList.valueOf(0x66E0BD4F), surface, null);
    }

    private Drawable inactiveTileDrawable() {
        GradientDrawable surface = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0xFF101216, 0xFF08090C});
        surface.setCornerRadius(dp(13));
        surface.setStroke(dp(1), 0xFF20242B);
        return new RippleDrawable(ColorStateList.valueOf(0x22FFFFFF), surface, null);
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

    @Override
    protected void onDestroy() {
        super.onDestroy();
        workers.shutdownNow();
        appListWorker.shutdownNow();
        selectionWorker.shutdownNow();
    }

    /** Lightweight premium black/gold background painted in Canvas, with no bitmap asset. */
    private final class CrownMarkView extends View {
        private final Paint metal = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Paint jewel = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path crownPath = new Path();

        CrownMarkView(Context context) {
            super(context);
            metal.setStyle(Paint.Style.FILL);
            metal.setShader(new LinearGradient(0, 0, 0, dp(24),
                    new int[]{0xFFFFF0B2, 0xFFE0BD4F, 0xFF9A7424},
                    null, Shader.TileMode.CLAMP));
            metal.setShadowLayer(dp(5), 0, dp(1), 0x887A5A19);
            jewel.setColor(0xFFFFF8DE);
            jewel.setStyle(Paint.Style.FILL);
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            float w = getWidth(), h = getHeight();
            crownPath.reset();
            crownPath.moveTo(w * .12f, h * .28f);
            crownPath.lineTo(w * .32f, h * .48f);
            crownPath.lineTo(w * .43f, h * .10f);
            crownPath.lineTo(w * .57f, h * .48f);
            crownPath.lineTo(w * .78f, h * .25f);
            crownPath.lineTo(w * .72f, h * .78f);
            crownPath.lineTo(w * .20f, h * .78f);
            crownPath.close();
            canvas.drawPath(crownPath, metal);
            canvas.drawRect(w * .20f, h * .82f, w * .73f, h * .94f, metal);
            canvas.drawCircle(w * .43f, h * .34f, dp(1.3f), jewel);
            canvas.drawCircle(w * .57f, h * .34f, dp(1.3f), jewel);
        }
    }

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
                    new int[]{0xFF090A0D, 0xFF101116, 0xFF050608},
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
