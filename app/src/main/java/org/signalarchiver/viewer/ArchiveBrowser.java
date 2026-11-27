package org.signalarchiver.viewer;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.res.Configuration;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.AbsListView;
import android.widget.ArrayAdapter;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.PopupMenu;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.signalarchiver.viewer.store.Vault;

import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;

/**
 * Unified chat/message browser. All Vault access is performed on the supplied
 * single-threaded executor; UI callbacks are discarded when their screen token,
 * request token or target view is stale.
 */
public final class ArchiveBrowser {

    public interface Host {
        void chooseLegacyBackup();
        void chooseModernBackup();
        void lockArchive();
        void showArchives();
        default void lockSettings() {}
    }

    private static final int PAGE = 24;
    private static final int SCREEN_NONE = 0;
    private static final int SCREEN_CHATS = 1;
    private static final int SCREEN_CONVERSATION = 2;

    private static final int TYPE_DATE = 0;
    private static final int TYPE_MESSAGE = 1;

    private static final int MATCH = ViewGroup.LayoutParams.MATCH_PARENT;
    private static final int WRAP = ViewGroup.LayoutParams.WRAP_CONTENT;

    private final Activity activity;
    private final ExecutorService io;
    private final Host host;
    private final ArchiveTheme theme;

    private final int background;
    private final int surface;
    private final int surfaceAlt;
    private final int textColor;
    private final int muted;
    private final int accent;
    private final int incomingBubble;
    private final int incomingText;
    private final int outgoingBubble;
    private final int outgoingText;
    private final int unknownBubble;
    private final int dateColor;
    private final int attachmentSurface;
    private final int bubbleMaxWidth;

    private final LinearLayout root;
    private final LinearLayout toolbar;
    private final Button back;
    private final TextView title;
    private final TextView subtitle;
    private final Button overflow;
    private final LinearLayout actions;
    private final Button firstAction;
    private final Button secondAction;
    private final Button latestAction;
    private final LinearLayout archivePages;
    private final TextView notice;
    private final FrameLayout content;
    private final ListView list;
    private final ScrollView emptyScroll;
    private final LinearLayout emptyLayout;
    private final MediaPreview media;
    private final InlineMedia inlineMedia;
    private final ChatGallery gallery;
    private ChatSearchDialog chatSearch;
    private AlertDialog callsDialog;
    private AlertDialog mediaChatsDialog;
    private int conversationOffset;

    private Vault vault;
    private int screen = SCREEN_NONE;
    private int screenToken;
    private View activeView;

    private boolean imported;
    private long omittedFrames;
    private long omittedBinaries;
    private long unavailableAttachments;
    private String chatNotice = "";
    private String archiveName = "";

    private final List<Vault.Chat> chats = new ArrayList<>();
    private ChatAdapter chatAdapter;
    private boolean chatLoading;
    private boolean chatHasMore;
    private int chatNextOffset;
    private int chatListPosition = -1;
    private int chatListTop;

    private final List<Vault.Message> messageAsc = new ArrayList<>();
    private final List<MessageRow> messageRows = new ArrayList<>();
    private final Set<String> expanded = new HashSet<>();
    private MessageAdapter messageAdapter;
    private boolean messageLoading;
    private boolean messageHasMore;
    private int messageNextOffset;
    private boolean userScrolledForOlder;
    private String currentChatId;
    private String currentChatTitle;

    private volatile int mediaRequestToken;
    private boolean mediaPaused;

    public ArchiveBrowser(Activity activity, ExecutorService io, Host host) {
        this.activity = activity;
        this.io = io;
        this.host = host;

        Configuration config = activity.getResources().getConfiguration();
        theme = ArchiveTheme.from(activity);
        background = theme.background();
        surface = theme.surface();
        surfaceAlt = theme.raised();
        textColor = theme.text();
        muted = theme.muted();
        accent = theme.accent();
        incomingBubble = surface;
        incomingText = textColor;
        outgoingBubble = theme.outgoing();
        outgoingText = theme.onOutgoing();
        unknownBubble = surfaceAlt;
        dateColor = muted;
        attachmentSurface = surfaceAlt;

        float fraction = config.orientation == Configuration.ORIENTATION_LANDSCAPE
                ? 0.62f : 0.78f;
        int screenWidth = activity.getResources().getDisplayMetrics().widthPixels;
        bubbleMaxWidth = Math.max(dp(160),
                (int) (screenWidth * fraction) - dp(56));

        root = new LinearLayout(activity);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(background);
        root.setFitsSystemWindows(false);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            v.setPadding(insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom());
            return insets;
        });

        toolbar = new LinearLayout(activity);
        toolbar.setOrientation(LinearLayout.HORIZONTAL);
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setMinimumHeight(dp(56));
        toolbar.setPadding(dp(6), dp(4), dp(6), dp(4));
        toolbar.setBackgroundColor(surface);

        back = new Button(activity);
        back.setText("‹");
        back.setAllCaps(false);
        back.setTextSize(TypedValue.COMPLEX_UNIT_SP, 28);
        back.setTextColor(accent);
        back.setBackgroundColor(Color.TRANSPARENT);
        back.setMinWidth(dp(48));
        back.setMinimumWidth(dp(48));
        back.setMinHeight(dp(48));
        back.setMinimumHeight(dp(48));
        back.setPadding(dp(8), 0, dp(8), 0);
        back.setVisibility(View.GONE);
        back.setOnClickListener(v -> {
            if (!handleBack()) host.showArchives();
        });
        toolbar.addView(back, new LinearLayout.LayoutParams(WRAP, dp(48)));

        LinearLayout titles = new LinearLayout(activity);
        titles.setOrientation(LinearLayout.VERTICAL);
        titles.setPadding(dp(8), 0, dp(8), 0);

        title = new TextView(activity);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 20);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(textColor);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);

        subtitle = new TextView(activity);
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        subtitle.setTextColor(muted);
        subtitle.setVisibility(View.GONE);

        titles.addView(title, new LinearLayout.LayoutParams(MATCH, WRAP));
        titles.addView(subtitle, new LinearLayout.LayoutParams(MATCH, WRAP));
        toolbar.addView(titles, new LinearLayout.LayoutParams(0, WRAP, 1f));

        var lock = shortcut();
        lock.setText("Lock");
        lock.setContentDescription("Lock archive");
        lock.setOnClickListener(v -> host.lockArchive());
        toolbar.addView(lock, new LinearLayout.LayoutParams(WRAP, WRAP));

        overflow = new Button(activity);
        overflow.setText("⋮");
        overflow.setContentDescription("More options");
        overflow.setAllCaps(false);
        overflow.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        overflow.setTextColor(accent);
        overflow.setBackgroundColor(Color.TRANSPARENT);
        overflow.setMinWidth(dp(48));
        overflow.setMinimumWidth(dp(48));
        overflow.setMinHeight(dp(48));
        overflow.setMinimumHeight(dp(48));
        overflow.setPadding(0, 0, 0, 0);
        overflow.setOnClickListener(v -> showOptions());
        toolbar.addView(overflow, new LinearLayout.LayoutParams(dp(48), dp(48)));

        root.addView(toolbar, new LinearLayout.LayoutParams(MATCH, WRAP));

        actions = new LinearLayout(activity);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setPadding(dp(16), dp(4), dp(16), dp(10));
        actions.setBackgroundColor(surface);
        firstAction = shortcut();
        secondAction = shortcut();
        var first = new LinearLayout.LayoutParams(0, WRAP, 1f);
        first.setMarginEnd(dp(8));
        actions.addView(firstAction, first);
        actions.addView(secondAction, new LinearLayout.LayoutParams(0, WRAP, 1f));
        latestAction = shortcut();
        latestAction.setText("Latest");
        actions.addView(latestAction, new LinearLayout.LayoutParams(0, WRAP, 0.8f));
        root.addView(actions, new LinearLayout.LayoutParams(MATCH, WRAP));

        notice = new TextView(activity);
        notice.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        notice.setTextColor(muted);
        notice.setPadding(dp(16), 0, dp(16), dp(8));
        notice.setVisibility(View.GONE);
        root.addView(notice, new LinearLayout.LayoutParams(MATCH, WRAP));

        content = new FrameLayout(activity);
        content.setBackgroundColor(background);
        root.addView(content, new LinearLayout.LayoutParams(MATCH, 0, 1f));

        archivePages = new LinearLayout(activity);
        archivePages.setPadding(dp(8), dp(6), dp(8), dp(6));
        archivePages.setBackgroundColor(surface);
        var chatsPage = addArchivePage("Chats", this::scrollChatListToTop);
        chatsPage.setBackground(theme.action(activity, accent, 12, false));
        chatsPage.setTextColor(theme.onAccent());
        addArchivePage("Media", this::showArchiveMedia);
        addArchivePage("Calls", this::showCalls);
        root.addView(archivePages, new LinearLayout.LayoutParams(MATCH, WRAP));

        list = new ListView(activity);
        list.setBackgroundColor(background);
        list.setDivider(null);
        list.setDividerHeight(0);
        list.setCacheColorHint(Color.TRANSPARENT);
        list.setClipToPadding(false);
        list.setPadding(0, dp(4), 0, dp(4));
        content.addView(list, new FrameLayout.LayoutParams(MATCH, MATCH));

        emptyScroll = new ScrollView(activity);
        emptyScroll.setFillViewport(true);
        emptyScroll.setSaveEnabled(false);
        emptyScroll.setBackgroundColor(background);

        emptyLayout = new LinearLayout(activity);
        emptyLayout.setOrientation(LinearLayout.VERTICAL);
        emptyLayout.setGravity(Gravity.CENTER_HORIZONTAL);
        emptyLayout.setPadding(dp(24), dp(24), dp(24), dp(24));
        emptyScroll.addView(emptyLayout, new FrameLayout.LayoutParams(MATCH, WRAP));
        content.addView(emptyScroll, new FrameLayout.LayoutParams(MATCH, MATCH));
        list.setEmptyView(emptyScroll);

        list.setOnItemClickListener((parent, view, position, id) -> {
            if (screen == SCREEN_CHATS && position >= 0 && position < chats.size()) {
                openChat(chats.get(position));
            }
        });

        inlineMedia = new InlineMedia(activity, io, bubbleMaxWidth);
        list.setOnScrollListener(new AbsListView.OnScrollListener() {
            @Override public void onScrollStateChanged(AbsListView view, int scrollState) {
                if (screen == SCREEN_CONVERSATION
                        && scrollState == AbsListView.OnScrollListener.SCROLL_STATE_TOUCH_SCROLL) {
                    userScrolledForOlder = true;
                }
            }

            @Override public void onScroll(AbsListView view, int firstVisibleItem,
                                           int visibleItemCount, int totalItemCount) {
                if (screen == SCREEN_CONVERSATION) inlineMedia.refresh();
                if (screen == SCREEN_CHATS && !chatLoading && chatHasMore
                        && chatAdapter != null && chatAdapter.getCount() > 0) {
                    int last = list.getLastVisiblePosition();
                    if (last >= chatAdapter.getCount() - 3) loadMoreChats();
                }
                if (screen == SCREEN_CONVERSATION && userScrolledForOlder
                        && !messageLoading && messageHasMore
                        && messageAdapter != null && messageAdapter.getCount() > 0
                        && list.getFirstVisiblePosition() <= 2) {
                    loadOlderMessages(false);
                }
            }
        });

        media = new MediaPreview(activity);
        gallery = new ChatGallery(activity, io, background, surface, textColor, accent);
    }

    public void showChats(Vault vault, int offset, String noticeText, String name) {
        dismissSearch();
        this.vault = vault;
        archiveName = name;
        final int token = ++screenToken;
        activeView = list;
        screen = SCREEN_CHATS;
        list.setItemsCanFocus(false);
        closeMedia();

        imported = false;
        omittedFrames = 0;
        omittedBinaries = 0;
        unavailableAttachments = 0;
        chatNotice = noticeText == null ? "" : noticeText;
        currentChatId = null;
        currentChatTitle = null;
        chatLoading = true;
        chatHasMore = true;
        chatNextOffset = 0;
        chatListPosition = -1;
        chatListTop = 0;
        messageLoading = false;
        messageHasMore = false;
        userScrolledForOlder = false;
        chats.clear();
        messageAsc.clear();
        messageRows.clear();
        expanded.clear();

        chatAdapter = new ChatAdapter();
        list.setAdapter(chatAdapter);
        showEmpty("Opening chats…", null);
        attachRoot();
        updateHeader();

        final Vault v = this.vault;
        if (v == null) {
            chatLoading = false;
            chatHasMore = false;
            showChatsReadError();
            return;
        }

        io.execute(() -> {
            try {
                boolean hasImport = v.hasImport();
                var notices = v.importNotices();
                List<Vault.Chat> page = v.recentChats(0, PAGE);
                final List<Vault.Chat> result = page == null
                        ? new ArrayList<Vault.Chat>() : page;
                final boolean importedResult = hasImport;
                post(token, list, () -> {
                    imported = importedResult;
                    omittedFrames = notices.skippedRecords();
                    omittedBinaries = notices.skippedBinaryRecords();
                    unavailableAttachments = notices.unavailableAttachments();
                    chatLoading = false;
                    chatHasMore = result.size() == PAGE;
                    chatNextOffset = result.size();
                    chats.addAll(result);
                    chatAdapter.notifyDataSetChanged();
                    updateHeader();
                    if (chats.isEmpty()) {
                        showChatsEmptyState();
                    } else {
                        maybeFillChatsAfterLayout(token);
                    }
                });
            } catch (Exception e) {
                post(token, list, () -> {
                    chatLoading = false;
                    chatHasMore = false;
                    showChatsReadError();
                });
            }
        });
    }

    public void showConversation(Vault vault, String chatId, String chatTitle, int offset) {
        dismissSearch();
        if (screen == SCREEN_CHATS) saveChatPosition();
        this.vault = vault;
        final int token = ++screenToken;
        activeView = list;
        screen = SCREEN_CONVERSATION;
        list.setItemsCanFocus(true);
        closeMedia();
        chatLoading = false;
        currentChatId = chatId;
        conversationOffset = offset;
        currentChatTitle = TextUtils.isEmpty(chatTitle) ? "Chat" : chatTitle;
        messageLoading = true;
        messageHasMore = true;
        messageNextOffset = 0;
        userScrolledForOlder = false;
        messageAsc.clear();
        messageRows.clear();
        expanded.clear();

        messageAdapter = new MessageAdapter();
        list.setAdapter(messageAdapter);
        showEmpty("Opening messages…", null);
        attachRoot();
        updateHeader();

        final Vault v = this.vault;
        final String id = chatId;
        if (v == null || id == null) {
            messageLoading = false;
            chatLoading = false;
            showConversationReadError();
            return;
        }

        io.execute(() -> {
            try {
                List<Vault.Message> page = v.recentMessages(id, offset, PAGE);
                final List<Vault.Message> result = page == null
                        ? new ArrayList<Vault.Message>() : page;
                post(token, list, () -> {
                    messageLoading = false;
                    messageHasMore = result.size() == PAGE;
                    messageNextOffset = offset + result.size();
                    if (!result.isEmpty()) {
                        ArrayList<Vault.Message> ascending = new ArrayList<>(result);
                        Collections.reverse(ascending);
                        messageAsc.addAll(ascending);
                        rebuildMessageRows();
                        messageAdapter.notifyDataSetChanged();
                    }
                    if (messageRows.isEmpty()) {
                        showEmpty("No messages in this chat.", null);
                        addEmptyAction("Back to chats", this::restoreChats, false);
                    } else {
                        list.post(() -> {
                            if (token != screenToken || screen != SCREEN_CONVERSATION) {
                                return;
                            }
                            list.setSelection(messageRows.size() - 1);
                            if (offset == 0) list.post(() -> maybeFillInitialMessages(token));
                        });
                    }
                });
            } catch (Exception e) {
                post(token, list, () -> {
                    messageLoading = false;
                    messageHasMore = false;
                    showConversationReadError();
                });
            }
        });
    }

    public boolean handleBack() {
        if (screen == SCREEN_CONVERSATION) {
            restoreChats();
            return true;
        }
        return false;
    }

    public void detach() {
        dismissSearch();
        screenToken++;
        mediaRequestToken++;
        closeMedia();
        activeView = null;
        screen = SCREEN_NONE;
        vault = null;

        imported = false;
        omittedFrames = 0;
        omittedBinaries = 0;
        unavailableAttachments = 0;
        chatNotice = "";
        archiveName = "";
        currentChatId = null;
        currentChatTitle = null;
        chatLoading = false;
        chatHasMore = false;
        chatNextOffset = 0;
        chatListPosition = -1;
        chatListTop = 0;
        messageLoading = false;
        messageHasMore = false;
        messageNextOffset = 0;
        userScrolledForOlder = false;

        chats.clear();
        messageAsc.clear();
        messageRows.clear();
        expanded.clear();
        chatAdapter = null;
        messageAdapter = null;

        list.setAdapter(null);
        emptyLayout.removeAllViews();
    }

    private void restoreChats() {
        dismissSearch();
        final int token = ++screenToken;
        closeMedia();
        screen = SCREEN_CHATS;
        list.setItemsCanFocus(false);
        activeView = list;
        chatLoading = false;
        messageLoading = false;
        messageHasMore = false;
        userScrolledForOlder = false;
        currentChatId = null;
        currentChatTitle = null;
        messageAsc.clear();
        messageRows.clear();
        expanded.clear();

        if (chatAdapter == null) chatAdapter = new ChatAdapter();
        list.setAdapter(chatAdapter);
        attachRoot();
        updateHeader();
        if (chats.isEmpty()) showChatsEmptyState();

        list.post(() -> {
            if (token == screenToken && screen == SCREEN_CHATS
                    && chatListPosition >= 0) {
                list.setSelectionFromTop(chatListPosition, chatListTop);
            }
        });
    }

    private void openChat(Vault.Chat chat) {
        if (chat == null || chat.id == null) return;
        saveChatPosition();
        showConversation(vault, chat.id, chat.title, 0);
    }

    private void saveChatPosition() {
        chatListPosition = list.getFirstVisiblePosition();
        View first = list.getChildAt(0);
        chatListTop = first == null ? 0 : first.getTop();
    }

    private void loadMoreChats() {
        if (chatLoading || !chatHasMore || screen != SCREEN_CHATS) return;
        final Vault v = vault;
        if (v == null) return;

        final int token = screenToken;
        final int offset = chatNextOffset;
        chatLoading = true;

        io.execute(() -> {
            try {
                List<Vault.Chat> page = v.recentChats(offset, PAGE);
                final List<Vault.Chat> result = page == null
                        ? new ArrayList<Vault.Chat>() : page;
                post(token, list, () -> {
                    chatLoading = false;
                    chatHasMore = result.size() == PAGE;
                    chatNextOffset = offset + result.size();
                    if (!result.isEmpty()) {
                        chats.addAll(result);
                        chatAdapter.notifyDataSetChanged();
                    }
                    if (chats.isEmpty()) {
                        showChatsEmptyState();
                    } else {
                        maybeFillChatsAfterLayout(token);
                    }
                });
            } catch (Exception e) {
                post(token, list, () -> {
                    chatLoading = false;
                    chatHasMore = false;
                    toast("Could not load more chats.");
                });
            }
        });
    }

    private void maybeFillChatsAfterLayout(final int token) {
        list.post(() -> {
            if (token != screenToken || screen != SCREEN_CHATS
                    || chatLoading || !chatHasMore) {
                return;
            }
            if (list.getHeight() <= 0) {
                // Rely on the next scroll/layout callback; do not repost.
                return;
            }
            if (!contentFillsList()) loadMoreChats();
        });
    }

    private void maybeFillInitialMessages(final int token) {
        list.post(() -> {
            if (token != screenToken || screen != SCREEN_CONVERSATION
                    || messageLoading || !messageHasMore) {
                return;
            }
            if (list.getHeight() <= 0) {
                // Rely on the next scroll/layout callback; do not repost.
                return;
            }
            if (!contentFillsList()) loadOlderMessages(true);
        });
    }

    private void loadOlderMessages(final boolean initialFill) {
        if (messageLoading || !messageHasMore || screen != SCREEN_CONVERSATION) return;
        final Vault v = vault;
        final String id = currentChatId;
        if (v == null || id == null) return;

        final int token = screenToken;
        final int offset = messageNextOffset;
        messageLoading = true;

        io.execute(() -> {
            try {
                List<Vault.Message> page = v.recentMessages(id, offset, PAGE);
                final List<Vault.Message> result = page == null
                        ? new ArrayList<Vault.Message>() : page;
                post(token, list, () -> {
                    messageLoading = false;
                    if (token != screenToken || screen != SCREEN_CONVERSATION) return;
                    if (result.size() < PAGE) messageHasMore = false;
                    if (result.isEmpty()) return;

                    // Immediate pre-commit anchor: capture in the UI callback,
                    // immediately before the rows change.
                    String anchorKey = null;
                    int anchorTop = 0;
                    if (!initialFill) {
                        int first = list.getFirstVisiblePosition();
                        int childCount = list.getChildCount();
                        for (int i = 0; i < childCount; i++) {
                            int position = first + i;
                            if (position < 0 || position >= messageRows.size()) continue;
                            if (messageRows.get(position).message == null) continue;
                            View child = list.getChildAt(i);
                            if (child == null) continue;
                            anchorKey = messageRows.get(position).key;
                            anchorTop = child.getTop() - list.getPaddingTop();
                            break;
                        }
                        if (anchorKey == null && first >= 0 && first < messageRows.size()) {
                            anchorKey = messageRows.get(first).key;
                            View child = list.getChildAt(0);
                            anchorTop = child == null
                                    ? 0 : child.getTop() - list.getPaddingTop();
                        }
                    }

                    messageNextOffset = offset + result.size();
                    ArrayList<Vault.Message> older = new ArrayList<>(result);
                    Collections.reverse(older);
                    messageAsc.addAll(0, older);
                    rebuildMessageRows();
                    messageAdapter.notifyDataSetChanged();

                    if (initialFill) {
                        list.setSelection(messageRows.size() - 1);
                        list.post(() -> maybeFillInitialMessages(token));
                    } else if (anchorKey != null) {
                        int index = indexOfRowKey(anchorKey);
                        if (index >= 0) {
                            list.setSelectionFromTop(index, anchorTop);
                        }
                    }
                });
            } catch (Exception e) {
                post(token, list, () -> {
                    messageLoading = false;
                    messageHasMore = false;
                    toast("Could not load older messages.");
                });
            }
        });
    }

    private boolean contentFillsList() {
        int count = list.getCount();
        if (count == 0) return false;
        int first = list.getFirstVisiblePosition();
        int last = list.getLastVisiblePosition();
        if (last < count - 1) return true;
        if (first > 0) return true;
        View lastChild = list.getChildAt(list.getChildCount() - 1);
        return lastChild != null && lastChild.getBottom() >= list.getHeight() - dp(2);
    }

    private void showOptions() {
        PopupMenu menu = new PopupMenu(activity, overflow);
        if (screen == SCREEN_CONVERSATION) {
            addMenuAction(menu, "Search in chat", this::showChatSearch);
            addMenuAction(menu, "All media", this::showChatMedia);
        }
        addMenuAction(menu, "Lock archive", host::lockArchive);
        addMenuAction(menu, "Archives", host::showArchives);
        addMenuAction(menu, "Privacy & locking", host::lockSettings);
        menu.show();
    }

    private void addMenuAction(PopupMenu menu, String title, Runnable action) {
        menu.getMenu().add(title).setOnMenuItemClickListener(item -> {
            action.run();
            return true;
        });
    }

    private void scrollChatListToTop() {
        list.setSelection(0);
    }

    private Button addArchivePage(String title, Runnable action) {
        Button button = shortcut();
        button.setText(title);
        button.setOnClickListener(view -> action.run());
        var params = new LinearLayout.LayoutParams(0, WRAP, 1f);
        params.setMarginStart(dp(4));
        params.setMarginEnd(dp(4));
        archivePages.addView(button, params);
        return button;
    }

    private Button shortcut() {
        var button = new Button(activity);
        button.setAllCaps(false);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        button.setTextColor(accent);
        button.setMinHeight(dp(48));
        button.setPadding(dp(8), 0, dp(8), 0);
        button.setStateListAnimator(null);
        button.setBackground(theme.action(activity, surfaceAlt, 12, false));
        return button;
    }

    private void showArchiveMedia() {
        Vault source = vault;
        if (source == null) return;
        dismissSearch();
        inlineMedia.stopPlayback();
        var rows = new ArrayAdapter<String>(activity, android.R.layout.simple_list_item_1);
        var conversations = new ArrayList<Vault.Chat>();
        var panel = new LinearLayout(activity);
        panel.setOrientation(LinearLayout.VERTICAL);
        var picker = new ListView(activity);
        picker.setAdapter(rows);
        panel.addView(picker, new LinearLayout.LayoutParams(MATCH, dp(320)));
        var more = shortcut();
        more.setText("More chats");
        more.setVisibility(View.GONE);
        panel.addView(more);
        var dialog = new AlertDialog.Builder(activity).setTitle("Media by chat").setView(panel)
                .setNegativeButton("Close", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        mediaChatsDialog = dialog;
        picker.setOnItemClickListener((parent, view, position, id) -> {
            if (position >= conversations.size()) return;
            Vault.Chat chat = conversations.get(position);
            dialog.dismiss();
            gallery.show(source, chat.id, chatTitle(chat),
                    attachment -> openAttachment(chat.id, attachment, null, false));
        });
        more.setOnClickListener(view -> loadMediaChats(source, dialog, rows, conversations, more));
        dialog.show();
        loadMediaChats(source, dialog, rows, conversations, more);
    }

    private void loadMediaChats(Vault source, AlertDialog dialog, ArrayAdapter<String> rows,
                                ArrayList<Vault.Chat> conversations, Button more) {
        int offset = conversations.size();
        more.setVisibility(View.GONE);
        io.execute(() -> {
            try {
                List<Vault.Chat> page = source.recentChats(offset, PAGE);
                activity.runOnUiThread(() -> {
                    if (mediaChatsDialog != dialog || !dialog.isShowing()) return;
                    if (offset == 0 && page.isEmpty()) {
                        rows.add("No chats in this archive.");
                        return;
                    }
                    conversations.addAll(page);
                    for (Vault.Chat chat : page) rows.add(chatTitle(chat));
                    more.setVisibility(page.size() == PAGE ? View.VISIBLE : View.GONE);
                });
            } catch (Exception failure) {
                activity.runOnUiThread(() -> {
                    if (mediaChatsDialog == dialog && dialog.isShowing()) rows.add("Could not load chats.");
                });
            }
        });
    }

    private void showChatMedia() {
        Vault source = vault;
        String chat = currentChatId;
        if (source != null && chat != null) {
            inlineMedia.stopPlayback();
            gallery.show(source, chat, currentChatTitle, attachment -> openAttachment(chat, attachment, null, false));
        }
    }

    private void showChatSearch() {
        Vault source = vault;
        if (source == null) return;
        int token = screenToken;
        dismissSearch();
        inlineMedia.stopPlayback();
        chatSearch = new ChatSearchDialog(activity, io, source, currentChatId, currentChatTitle, match -> {
            if (token == screenToken && source == vault) {
                showConversation(source, match.chat(), match.title(), match.hit().offset());
            }
        });
        chatSearch.show();
    }

    private void dismissSearch() {
        if (mediaChatsDialog != null) {
            mediaChatsDialog.dismiss();
            mediaChatsDialog = null;
        }
        if (callsDialog != null) {
            callsDialog.dismiss();
            callsDialog = null;
        }
        if (chatSearch == null) return;
        chatSearch.dismiss();
        chatSearch = null;
    }

    private void showCalls() {
        Vault source = vault;
        if (source == null) return;
        dismissSearch();
        var rows = new ArrayAdapter<String>(activity, android.R.layout.simple_list_item_1);
        rows.add("Loading calls…");
        var dialog = new AlertDialog.Builder(activity).setTitle("Calls").setAdapter(rows, null)
                .setNegativeButton("Close", null).create();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        callsDialog = dialog;
        dialog.show();
        io.execute(() -> {
            List<String> result = new ArrayList<>();
            try {
                var time = DateFormat.getDateTimeInstance();
                for (var call : source.callHistory()) {
                    var details = new ArrayList<String>();
                    if (call.type() != null) details.add(call.type());
                    if (call.direction() != null) details.add(call.direction());
                    if (call.state() != null) details.add(call.state());
                    details.add(time.format(new Date(call.time())));
                    result.add((call.peer() == null ? "Unknown contact" : call.peer())
                            + "\n" + String.join(" · ", details));
                }
                if (result.isEmpty()) result.add("No call records saved in this archive.");
            } catch (Exception failure) {
                result.clear();
                result.add("Could not read archived calls.");
            }
            activity.runOnUiThread(() -> {
                if (callsDialog != dialog || !dialog.isShowing()) return;
                rows.clear();
                rows.addAll(result);
            });
        });
    }

    private void updateHeader() {
        back.setVisibility(screen != SCREEN_NONE ? View.VISIBLE : View.GONE);
        back.setContentDescription(screen == SCREEN_CONVERSATION ? "Back to chats" : "Back to archives");

        archivePages.setVisibility(screen == SCREEN_CHATS && imported ? View.VISIBLE : View.GONE);
        latestAction.setVisibility(screen == SCREEN_CONVERSATION && conversationOffset > 0 ? View.VISIBLE : View.GONE);
        if (screen == SCREEN_CONVERSATION) {
            latestAction.setOnClickListener(v -> showConversation(vault, currentChatId, currentChatTitle, 0));
            secondAction.setVisibility(View.VISIBLE);
            title.setText(TextUtils.isEmpty(currentChatTitle) ? "Chat" : currentChatTitle);
            boolean textOnly = currentChatId != null && isTextOnly(currentChatId);
            subtitle.setText(textOnly ? "Text-only archive · Attachments unavailable" : "");
            subtitle.setVisibility(textOnly ? View.VISIBLE : View.GONE);
            firstAction.setText("Search in chat");
            firstAction.setOnClickListener(v -> showChatSearch());
            secondAction.setText("All media");
            secondAction.setOnClickListener(v -> showChatMedia());
            actions.setVisibility(View.VISIBLE);
        } else {
            title.setText(archiveName);
            subtitle.setVisibility(View.GONE);
            firstAction.setText("Search archive");
            firstAction.setOnClickListener(v -> showChatSearch());
            secondAction.setVisibility(View.GONE);
            actions.setVisibility(screen == SCREEN_CHATS && imported ? View.VISIBLE : View.GONE);
        }

        StringBuilder details = new StringBuilder();
        if (imported && screen == SCREEN_CHATS) {
            if (unavailableAttachments > 0) {
                details.append(unavailableAttachments == 1 ? "One attachment file unavailable"
                        : unavailableAttachments + " attachment files unavailable");
            }
            if (omittedFrames > 0 || omittedBinaries > 0) {
                if (details.length() > 0) details.append('\n');
                details.append(omittedFrames).append(" records and ")
                        .append(omittedBinaries).append(" binary records skipped");
            }
        }
        if (!TextUtils.isEmpty(chatNotice)) {
            if (details.length() > 0) details.append('\n');
            details.append(chatNotice);
        }

        if (details.length() > 0) {
            notice.setText(details.toString());
            notice.setVisibility(View.VISIBLE);
        } else {
            notice.setText("");
            notice.setVisibility(View.GONE);
        }
    }

    private void showChatsEmptyState() {
        if (imported) {
            showEmpty("No chats in this archive.", null);
        } else {
            showEmpty("Import a backup", "Keep the original backup and its Signal recovery key or passphrase somewhere safe.");
            addEmptyAction("Legacy backup file", host::chooseLegacyBackup, true);
            addEmptyAction("Modern backup folder", host::chooseModernBackup, false);
        }
    }

    private void showChatsReadError() {
        showEmpty("Could not read the archive",
                "Lock the archive and try again.");
        addEmptyAction("Lock archive", host::lockArchive, false);
    }

    private void showConversationReadError() {
        showEmpty("Could not read this conversation",
                "Go back to chats or lock the archive.");
        addEmptyAction("Back to chats", this::restoreChats, false);
        addEmptyAction("Lock archive", host::lockArchive, false);
    }

    private void showEmpty(String heading, String body) {
        emptyLayout.removeAllViews();
        if (!TextUtils.isEmpty(heading)) {
            TextView h = new TextView(activity);
            h.setText(heading);
            h.setTextSize(TypedValue.COMPLEX_UNIT_SP, 18);
            h.setTypeface(Typeface.DEFAULT_BOLD);
            h.setTextColor(textColor);
            h.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(MATCH, WRAP);
            lp.bottomMargin = dp(10);
            emptyLayout.addView(h, lp);
        }
        if (!TextUtils.isEmpty(body)) {
            TextView b = new TextView(activity);
            b.setText(body);
            b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
            b.setTextColor(muted);
            b.setGravity(Gravity.CENTER);
            b.setLineSpacing(dp(2), 1.15f);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(MATCH, WRAP);
            lp.bottomMargin = dp(12);
            emptyLayout.addView(b, lp);
        }
    }

    private void addEmptyAction(String label, Runnable action, boolean primary) {
        Button button = new Button(activity);
        button.setText(label);
        button.setAllCaps(false);
        button.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        button.setTextColor(primary ? theme.onAccent() : textColor);
        button.setBackground(rounded(primary ? accent : surfaceAlt, dp(10)));
        button.setMinHeight(dp(48));
        button.setMinimumHeight(dp(48));
        button.setPadding(dp(12), dp(8), dp(12), dp(8));
        button.setOnClickListener(v -> action.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(MATCH, WRAP);
        lp.topMargin = dp(8);
        emptyLayout.addView(button, lp);
    }

    private void rebuildMessageRows() {
        messageRows.clear();
        long lastDay = Long.MIN_VALUE;
        for (Vault.Message message : messageAsc) {
            long day = dayKey(message.timestampMillis);
            if (day != lastDay) {
                messageRows.add(MessageRow.date(day, dateLabel(message.timestampMillis)));
                lastDay = day;
            }
            messageRows.add(MessageRow.message(message));
        }
    }

    private int indexOfRowKey(String key) {
        for (int i = 0; i < messageRows.size(); i++) {
            if (messageRows.get(i).key.equals(key)) return i;
        }
        return -1;
    }

    private long dayKey(long millis) {
        Calendar c = Calendar.getInstance();
        c.setTimeInMillis(millis);
        return c.get(Calendar.YEAR) * 1000L + c.get(Calendar.DAY_OF_YEAR);
    }

    private String dateLabel(long millis) {
        Calendar then = Calendar.getInstance();
        then.setTimeInMillis(millis);
        Calendar now = Calendar.getInstance();
        if (sameDay(then, now)) return "Today";

        Calendar yesterday = Calendar.getInstance();
        yesterday.add(Calendar.DAY_OF_YEAR, -1);
        if (sameDay(then, yesterday)) return "Yesterday";

        return DateFormat.getDateInstance(DateFormat.MEDIUM)
                .format(new Date(millis));
    }

    private boolean sameDay(Calendar a, Calendar b) {
        return a.get(Calendar.YEAR) == b.get(Calendar.YEAR)
                && a.get(Calendar.DAY_OF_YEAR) == b.get(Calendar.DAY_OF_YEAR);
    }

    private String chatTime(long millis) {
        if (millis <= 0) return "";
        Calendar then = Calendar.getInstance();
        then.setTimeInMillis(millis);
        Calendar now = Calendar.getInstance();
        if (sameDay(then, now)) {
            return DateFormat.getTimeInstance(DateFormat.SHORT)
                    .format(new Date(millis));
        }
        return DateFormat.getDateInstance(DateFormat.MEDIUM)
                .format(new Date(millis));
    }

    private String detailText(Vault.Message message) {
        StringBuilder value = new StringBuilder();
        if (message.timestampMillis > 0) {
            value.append(DateFormat.getTimeInstance(DateFormat.SHORT)
                    .format(new Date(message.timestampMillis)));
        }

        if (!TextUtils.isEmpty(message.sender)) {
            if (value.length() > 0) value.append(" · ");
            value.append(message.sender);
        }

        if (value.length() > 0) value.append(" · ");
        if (message.outgoing == null) {
            value.append("Direction unknown");
        } else if (Boolean.TRUE.equals(message.outgoing)) {
            value.append("Outgoing");
        } else {
            value.append("Incoming");
        }

        value.append(" · ");
        if (message.sourceCount > 1) {
            value.append("Present in ").append(message.sourceCount)
                    .append(" archived sources");
        } else if (message.sourceCount == 1) {
            value.append("One archived source");
        } else {
            value.append("Source count unavailable");
        }
        return value.toString();
    }

    private boolean canOpenAttachment(Vault source, String chat) {
        if (source == null || source != vault || chat == null) return false;
        return (screen == SCREEN_CONVERSATION && chat.equals(currentChatId))
                || (screen == SCREEN_CHATS && gallery.displays(source, chat));
    }

    private void openAttachment(String chatId, ChatMediaPage.Item item, MediaNavigation previous,
                                boolean previousInGallery) {
        final Vault v = vault;
        if (!canOpenAttachment(v, chatId) || item.messageId() == null) return;
        final int token = screenToken;
        final int request = ++mediaRequestToken;
        final View expected = activeView;
        inlineMedia.stopPlayback();

        io.execute(() -> {
            ChatMediaPage.Item target = item;
            Vault.Attachment data = null;
            try {
                if (previous != null) {
                    target = adjacentAttachment(v, chatId, item, previousInGallery, request);
                }
                if (target != null && request == mediaRequestToken) {
                    data = v.openAttachment(chatId, target.messageId(), target.index());
                }
            } catch (Exception ignored) {
                data = null;
            }

            final Vault.Attachment result = data;
            final ChatMediaPage.Item found = target;
            activity.runOnUiThread(() -> {
                if (token != screenToken || request != mediaRequestToken
                        || expected != activeView || mediaPaused || !canOpenAttachment(v, chatId)
                        || activity.isFinishing() || activity.isDestroyed()
                        || (previous != null && !media.isOpen(previous))) {
                    wipe(result);
                    return;
                }
                if (found == null) {
                    toast(previousInGallery ? "First item in this gallery." : "Last item in this gallery.");
                    return;
                }
                if (result == null) {
                    toast("Media unavailable.");
                    return;
                }
                try {
                    media.open(result, found.name(), new MediaNavigation(chatId, found));
                } catch (RuntimeException e) {
                    closePhoto();
                    wipe(result);
                    toast("Media unavailable.");
                }
            });
        });
    }

    private final class MediaNavigation implements MediaPreview.Navigation {
        final String chat;
        final ChatMediaPage.Item item;

        MediaNavigation(String chat, ChatMediaPage.Item item) {
            this.chat = chat;
            this.item = item;
        }

        @Override public void move(boolean previousInGallery) {
            if (!media.isOpen(this)) return;
            openAttachment(chat, item, this, previousInGallery);
        }


        @Override public void closed() { mediaRequestToken++; }
    }

    private ChatMediaPage.Item adjacentAttachment(Vault source, String chat, ChatMediaPage.Item item,
                                                   boolean previousInGallery, int request) throws Exception {
        final int pageSize = 48;
        ChatMediaPage.Kind kind = ChatMediaPage.kind(item.mime());
        int boundary = item.messageOffset();
        while (boundary >= 0 && request == mediaRequestToken) {
            int start = previousInGallery ? Math.max(0, boundary - pageSize + 1) : boundary;
            int size = previousInGallery ? boundary - start + 1 : pageSize;
            ChatMediaPage.Page page = ChatMediaPage.read(source, chat, kind, start, size);
            ChatMediaPage.Item nearest = null;
            for (ChatMediaPage.Item other : page.items()) {
                int comparison = Integer.compare(other.messageOffset(), item.messageOffset());
                if (comparison == 0) comparison = Integer.compare(other.index(), item.index());
                if (previousInGallery && comparison < 0) nearest = other;
                if (!previousInGallery && comparison > 0) return other;
            }
            if (nearest != null) return nearest;
            if (!previousInGallery && page.exhausted()) return null;
            boundary = previousInGallery ? start - 1 : page.nextOffset();
        }
        return null;
    }

    private void closeMedia() {
        mediaRequestToken++;
        gallery.close();
        inlineMedia.clear();
        closePhoto();
    }

    void pauseMedia() {
        dismissSearch();
        mediaPaused = true;
        mediaRequestToken++;
        gallery.close();
        closePhoto();
        inlineMedia.pause();
    }
    void resumeMedia() { mediaPaused = false; inlineMedia.resume(); }

    private void closePhoto() {
        try {
            media.close();
        } catch (RuntimeException ignored) {
        }
    }

    private void wipe(Vault.Attachment attachment) {
        if (attachment != null) attachment.close();
    }

    private void attachRoot() {
        if (root.getParent() != null) {
            ((ViewGroup) root.getParent()).removeView(root);
        }
        activity.setContentView(root);
    }

    private void post(int token, View expected, Runnable action) {
        activity.runOnUiThread(() -> {
            if (token != screenToken
                    || expected == null
                    || expected != activeView
                    || activity.isFinishing()
                    || activity.isDestroyed()) {
                return;
            }
            action.run();
        });
    }

    private void toast(String message) {
        if (!activity.isFinishing() && !activity.isDestroyed()) {
            Toast.makeText(activity, message, Toast.LENGTH_SHORT).show();
        }
    }

    private int dp(float value) {
        return Math.round(value * activity.getResources().getDisplayMetrics().density);
    }

    private GradientDrawable rounded(int color, int radius) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setShape(GradientDrawable.RECTANGLE);
        drawable.setColor(color);
        drawable.setCornerRadius(radius);
        return drawable;
    }

    private String chatTitle(Vault.Chat chat) {
        return TextUtils.isEmpty(chat.title) ? "Untitled chat" : chat.title;
    }

    private final class ChatAdapter extends BaseAdapter {
        @Override public int getCount() {
            return chats.size();
        }

        @Override public Vault.Chat getItem(int position) {
            return chats.get(position);
        }

        @Override public long getItemId(int position) {
            return position;
        }

        @Override public View getView(int position, View convertView, ViewGroup parent) {
            View row = convertView;
            if (row == null) row = createChatRow();
            bindChatRow(row, chats.get(position));
            return row;
        }
    }

    private static final class ChatHolder {
        TextView initial;
        TextView title;
        TextView preview;
        TextView time;
    }

    private View createChatRow() {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setMinimumHeight(dp(72));
        row.setPadding(dp(16), dp(10), dp(16), dp(10));
        row.setBackground(theme.action(activity, surface, 0, false));

        TextView initial = new TextView(activity);
        initial.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        initial.setTypeface(Typeface.DEFAULT_BOLD);
        initial.setTextColor(accent);
        initial.setGravity(Gravity.CENTER);
        initial.setBackground(rounded(surfaceAlt, dp(21)));
        initial.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        var initialLayout = new LinearLayout.LayoutParams(dp(42), dp(42));
        initialLayout.setMarginEnd(dp(12));
        row.addView(initial, initialLayout);

        LinearLayout textColumn = new LinearLayout(activity);
        textColumn.setOrientation(LinearLayout.VERTICAL);

        TextView title = new TextView(activity);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        title.setTextColor(textColor);
        title.setSingleLine(true);
        title.setEllipsize(TextUtils.TruncateAt.END);

        TextView preview = new TextView(activity);
        preview.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        preview.setTextColor(muted);
        preview.setSingleLine(true);
        preview.setEllipsize(TextUtils.TruncateAt.END);

        textColumn.addView(title, new LinearLayout.LayoutParams(MATCH, WRAP));
        textColumn.addView(preview, new LinearLayout.LayoutParams(MATCH, WRAP));

        TextView time = new TextView(activity);
        time.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        time.setTextColor(muted);
        time.setGravity(Gravity.END);
        time.setPadding(dp(10), 0, 0, 0);
        time.setSingleLine(true);

        row.addView(textColumn, new LinearLayout.LayoutParams(0, WRAP, 1f));
        row.addView(time, new LinearLayout.LayoutParams(WRAP, WRAP));

        ChatHolder holder = new ChatHolder();
        holder.initial = initial;
        holder.title = title;
        holder.preview = preview;
        holder.time = time;
        row.setTag(holder);
        return row;
    }

    private void bindChatRow(View view, Vault.Chat chat) {
        ChatHolder holder = (ChatHolder) view.getTag();
        String title = chatTitle(chat);
        holder.title.setText(title);
        holder.initial.setText(title.isEmpty() ? "?" : new String(Character.toChars(title.codePointAt(0)))
                .toUpperCase(java.util.Locale.getDefault()));

        String preview = chat.preview;
        if (isTextOnly(chat.id)) {
            preview = TextUtils.isEmpty(preview) ? "Text-only import" : "Text-only import · " + preview;
        }
        holder.preview.setText(preview);
        holder.preview.setVisibility(TextUtils.isEmpty(preview) ? View.GONE : View.VISIBLE);

        String time = chatTime(chat.lastTimestampMillis);
        holder.time.setText(time);
        holder.time.setVisibility(TextUtils.isEmpty(time) ? View.GONE : View.VISIBLE);

        StringBuilder description = new StringBuilder(title);
        if (!TextUtils.isEmpty(preview)) description.append(". ").append(preview);
        if (!TextUtils.isEmpty(time)) description.append(". ").append(time);
        view.setContentDescription(description.toString());
    }

    private static boolean isTextOnly(String chatId) {
        return !chatId.startsWith("retained:") && !chatId.startsWith("legacy-page:")
                && !chatId.startsWith("streamed-merged:");
    }

    private final class MessageAdapter extends BaseAdapter {
        @Override public int getCount() {
            return messageRows.size();
        }

        @Override public Object getItem(int position) {
            return messageRows.get(position);
        }

        @Override public long getItemId(int position) {
            return messageRows.get(position).key.hashCode();
        }

        @Override public int getViewTypeCount() {
            return 2;
        }

        @Override public int getItemViewType(int position) {
            return messageRows.get(position).type;
        }

        @Override public View getView(int position, View convertView, ViewGroup parent) {
            MessageRow row = messageRows.get(position);
            if (row.type == TYPE_DATE) {
                TextView date;
                if (convertView instanceof TextView) {
                    date = (TextView) convertView;
                } else {
                    date = new TextView(activity);
                    date.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
                    date.setTypeface(Typeface.DEFAULT_BOLD);
                    date.setTextColor(dateColor);
                    date.setGravity(Gravity.CENTER);
                    date.setPadding(dp(12), dp(12), dp(12), dp(6));
                }
                date.setText(row.dateLabel);
                return date;
            }

            View messageView = convertView;
            if (messageView == null || !(messageView.getTag() instanceof MessageHolder)) {
                messageView = createMessageRow();
            }
            bindMessageRow(messageView, row.message);
            return messageView;
        }
    }

    private static final class MessageHolder {
        FrameLayout outer;
        LinearLayout bubble;
        TextView sender;
        TextView body;
        TextView details;
        LinearLayout media;
    }

    private static final class MessageRow {
        final int type;
        final String key;
        final String dateLabel;
        final Vault.Message message;

        private MessageRow(int type, String key, String dateLabel, Vault.Message message) {
            this.type = type;
            this.key = key;
            this.dateLabel = dateLabel;
            this.message = message;
        }

        static MessageRow date(long day, String label) {
            return new MessageRow(TYPE_DATE, "D" + day, label, null);
        }

        static MessageRow message(Vault.Message message) {
            return new MessageRow(TYPE_MESSAGE, messageKey(message), null, message);
        }

        private static String messageKey(Vault.Message message) {
            if (message.id != null) return "M" + message.id;
            return "M" + message.timestampMillis + ":"
                    + String.valueOf(message.sender) + ":"
                    + System.identityHashCode(message);
        }
    }

    private View createMessageRow() {
        FrameLayout outer = new FrameLayout(activity);
        outer.setPadding(dp(12), dp(3), dp(12), dp(3));

        LinearLayout bubble = new LinearLayout(activity);
        bubble.setOrientation(LinearLayout.VERTICAL);
        bubble.setPadding(dp(12), dp(8), dp(12), dp(8));
        bubble.setMinimumHeight(dp(44));

        TextView sender = new TextView(activity);
        sender.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        sender.setMaxWidth(bubbleMaxWidth);
        sender.setSingleLine(true);
        sender.setEllipsize(TextUtils.TruncateAt.END);
        sender.setTypeface(Typeface.DEFAULT_BOLD);
        sender.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);

        TextView body = new TextView(activity);
        body.setTextSize(TypedValue.COMPLEX_UNIT_SP, 16);
        body.setTextColor(textColor);
        body.setMaxWidth(bubbleMaxWidth);
        body.setLineSpacing(dp(2), 1.1f);
        body.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);

        TextView details = new TextView(activity);
        details.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        details.setTextColor(muted);
        details.setMaxWidth(bubbleMaxWidth);
        details.setVisibility(View.GONE);
        details.setLineSpacing(dp(1), 1.05f);

        LinearLayout mediaList = new LinearLayout(activity);
        mediaList.setOrientation(LinearLayout.VERTICAL);
        mediaList.setVisibility(View.GONE);

        bubble.addView(sender, new LinearLayout.LayoutParams(WRAP, WRAP));
        bubble.addView(mediaList, new LinearLayout.LayoutParams(WRAP, WRAP));
        LinearLayout.LayoutParams bodyParams = new LinearLayout.LayoutParams(WRAP, WRAP);
        bodyParams.topMargin = dp(2);
        bubble.addView(body, bodyParams);

        LinearLayout.LayoutParams detailsParams = new LinearLayout.LayoutParams(WRAP, WRAP);
        detailsParams.topMargin = dp(4);
        bubble.addView(details, detailsParams);

        outer.addView(bubble, new FrameLayout.LayoutParams(WRAP, WRAP));

        MessageHolder holder = new MessageHolder();
        holder.outer = outer;
        holder.bubble = bubble;
        holder.sender = sender;
        holder.body = body;
        holder.details = details;
        holder.media = mediaList;
        outer.setTag(holder);
        return outer;
    }

    private void bindMessageRow(View view, Vault.Message message) {
        MessageHolder holder = (MessageHolder) view.getTag();
        int gravity;
        int bubbleColor;
        int foreground;

        if (message.outgoing == null) {
            gravity = Gravity.CENTER_HORIZONTAL;
            bubbleColor = unknownBubble;
            foreground = textColor;
        } else if (Boolean.TRUE.equals(message.outgoing)) {
            gravity = Gravity.END;
            bubbleColor = outgoingBubble;
            foreground = outgoingText;
        } else {
            gravity = Gravity.START;
            bubbleColor = incomingBubble;
            foreground = incomingText;
        }

        FrameLayout.LayoutParams bubbleParams =
                (FrameLayout.LayoutParams) holder.bubble.getLayoutParams();
        bubbleParams.gravity = gravity;
        holder.bubble.setLayoutParams(bubbleParams);
        holder.bubble.setBackground(rounded(bubbleColor, dp(16)));

        String sender = senderLabel(message);
        holder.sender.setText(sender);
        holder.sender.setTextColor(foreground);
        holder.body.setTextColor(foreground);
        holder.details.setTextColor(foreground);

        String bodyText = message.body;
        if (!TextUtils.isEmpty(bodyText)) {
            holder.body.setText(bodyText);
            holder.body.setVisibility(View.VISIBLE);
        } else if (message.attachments.isEmpty()) {
            holder.body.setText("Empty message");
            holder.body.setVisibility(View.VISIBLE);
        } else {
            holder.body.setVisibility(View.GONE);
        }

        String chatId = currentChatId;
        int panel = Boolean.TRUE.equals(message.outgoing) ? Color.argb(38, 255, 255, 255) : attachmentSurface;
        inlineMedia.bind(holder.media, vault, chatId, message.id, message.attachments, panel, foreground,
                index -> {
                    int offset = messageAsc.size() - 1 - messageAsc.indexOf(message);
                    if (offset >= messageAsc.size()) return;
                    Vault.AttachmentInfo part = message.attachments.get(index);
                    openAttachment(chatId, new ChatMediaPage.Item(message.id, index, part.mime(), part.name(), offset),
                            null, false);
                });

        boolean isExpanded = message.id != null && expanded.contains(message.id);
        applyDetails(holder, message, isExpanded);

        holder.bubble.setClickable(true);
        holder.bubble.setFocusable(true);
        holder.bubble.setContentDescription(
                sender + ". " + (TextUtils.isEmpty(bodyText)
                        ? (!message.attachments.isEmpty() ? "Attachment" : "Empty message") : bodyText)
                        + ". Tap for message details.");
        holder.bubble.setOnClickListener(v -> {
            if (message.id == null) return;
            boolean open = expanded.contains(message.id);
            if (open) expanded.remove(message.id);
            else expanded.add(message.id);
            applyDetails(holder, message, !open);
        });
    }

    private String senderLabel(Vault.Message message) {
        if (message.outgoing == null) return "Sender unavailable";
        if (Boolean.TRUE.equals(message.outgoing)) return "You";
        if (!TextUtils.isEmpty(message.displaySender)) return message.displaySender;
        if (currentChatId != null && currentChatId.startsWith("retained:")
                && !TextUtils.isEmpty(currentChatTitle) && !fallbackTitle(currentChatTitle)) {
            return currentChatTitle;
        }
        return "Incoming";
    }

    private static boolean fallbackTitle(String title) {
        return "Chat".equals(title) || "Untitled chat".equals(title)
                || title.startsWith("aci:") || title.startsWith("unresolved / ");
    }

    private void applyDetails(MessageHolder holder, Vault.Message message, boolean open) {
        if (open) {
            holder.details.setText(detailText(message));
            holder.details.setVisibility(View.VISIBLE);
        } else {
            holder.details.setVisibility(View.GONE);
        }
    }
}
