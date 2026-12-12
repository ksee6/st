/**
 * @file Terminal.cpp
 * @brief Unified terminal implementation for ::Record.
 */

#include "../../../include/St/Record/Terminal.hpp"
#include <stdio.h>
#include <termios.h>
#include <unistd.h>

namespace Record {

/**
 * @file Color.cpp
 * @brief ANSI styling and 24-bit TrueColor RGB terminal colors implementation.
 */



String Bold(const String &s) { return "\x1b[1m" + s + "\x1b[22m"; }
String Italic(const String &s) { return "\x1b[3m" + s + "\x1b[23m"; }
String Underline(const String &s) { return "\x1b[4m" + s + "\x1b[24m"; }
String Strike(const String &s) { return "\x1b[9m" + s + "\x1b[29m"; }
String Dim(const String &s) { return "\x1b[2m" + s + "\x1b[22m"; }

String RGB(const String &s, u8 r, u8 g, u8 b) {
  return "\x1b[38;2;" + String::fromNumber((int)r) + ";" + String::fromNumber((int)g) + ";" + String::fromNumber((int)b) + "m" + s + "\x1b[0m";
}

String RGB(const String &s, u8 r1, u8 g1, u8 b1, u8 r2, u8 g2, u8 b2) {
  String res;
  usz len = s.length();
  if (len == 0) return "";
  for (usz i = 0; i < len; ++i) {
    float t = (len > 1) ? (float)i / (float)(len - 1) : 0.0f;
    u8 r = (u8)(r1 + t * (r2 - r1));
    u8 g = (u8)(g1 + t * (g2 - g1));
    u8 b = (u8)(b1 + t * (b2 - b1));
    String ch;
    ch.push(s[i]);
    res += RGB(ch, r, g, b);
  }
  return res;
}

String BRGB(const String &s, u8 r, u8 g, u8 b) {
  return "\x1b[48;2;" + String::fromNumber((int)r) + ";" + String::fromNumber((int)g) + ";" + String::fromNumber((int)b) + "m" + s + "\x1b[0m";
}

String BRGB(const String &s, u8 r1, u8 g1, u8 b1, u8 r2, u8 g2, u8 b2) {
  String res;
  usz len = s.length();
  if (len == 0) return "";
  for (usz i = 0; i < len; ++i) {
    float t = (len > 1) ? (float)i / (float)(len - 1) : 0.0f;
    u8 r = (u8)(r1 + t * (r2 - r1));
    u8 g = (u8)(g1 + t * (g2 - g1));
    u8 b = (u8)(b1 + t * (b2 - b1));
    String ch;
    ch.push(s[i]);
    res += BRGB(ch, r, g, b);
  }
  return res;
}

String Cyan(const String &s) { return "\x1b[36m" + s + "\x1b[0m"; }
String Magenta(const String &s) { return "\x1b[35m" + s + "\x1b[0m"; }
String Yellow(const String &s) { return "\x1b[33m" + s + "\x1b[0m"; }
String White(const String &s) { return "\x1b[37m" + s + "\x1b[0m"; }
String Black(const String &s) { return "\x1b[30m" + s + "\x1b[0m"; }
String Gray(const String &s) { return "\x1b[90m" + s + "\x1b[0m"; }
String Red(const String &s) { return "\x1b[31m" + s + "\x1b[0m"; }
String Green(const String &s) { return "\x1b[32m" + s + "\x1b[0m"; }
String Blue(const String &s) { return "\x1b[34m" + s + "\x1b[0m"; }



/**
 * @file Box.cpp
 * @brief Terminal UI box formatting, tables, and hyperlinks implementation.
 */



static usz visualLength(const String &s) {
  usz len = 0;
  bool inEscape = false;
  for (usz i = 0; i < s.length(); ++i) {
    if (s[i] == '\x1b') inEscape = true;
    else if (inEscape && (s[i] == 'm' || s[i] == '\\')) inEscape = false;
    else if (!inEscape) len++;
  }
  return len;
}

String Link(const String &text, const String &url) {
  return "\x1b]8;;" + url + "\x1b\\" + text + "\x1b]8;;\x1b\\";
}

String Table(const Array<String> &arr) {
  usz cols = 1;
  Array<usz> colWidths;
  colWidths.push(0);

  usz rows = arr.size();
  for (usz r = 0; r < rows; ++r) {
    usz len = visualLength(arr[r]);
    if (len > colWidths[0]) colWidths[0] = len;
  }

  String res;
  for (usz r = 0; r < rows; ++r) {
    String val = arr[r];
    res += val.padEnd(colWidths[0] + 2 + (val.length() - visualLength(val)));
    res += "\n";
  }
  return res;
}

String Box(const String &content, const String &title) {
  Array<String> lines = content.split("\n");
  usz maxLen = visualLength(title);
  for (usz i = 0; i < lines.size(); ++i) {
    usz vln = visualLength(lines[i]);
    if (vln > maxLen) maxLen = vln;
  }

  String res;
  res += "┌─";
  if (!title.isEmpty()) {
    res += " " + Bold(title) + " ";
    usz visTitle = visualLength(title);
    if (maxLen + 1 > visTitle) {
      for (usz i = 0; i < maxLen + 1 - visTitle; ++i) res += "─";
    }
  } else {
    for (usz i = 0; i < maxLen + 3; ++i) res += "─";
  }
  res += "┐\n";

  for (usz i = 0; i < lines.size(); ++i) {
    usz vln = visualLength(lines[i]);
    usz len = lines[i].length();
    usz targetLen = (len >= vln) ? (maxLen + (len - vln)) : maxLen;
    res += "│  " + lines[i].padEnd(targetLen) + "  │\n";
  }

  res += "└";
  for (usz i = 0; i < maxLen + 4; ++i) res += "─";
  res += "┘\n";

  return res;
}



/**
 * @file Progress.cpp
 * @brief Terminal progress indicators, spinners, and progress bars implementation.
 */



static u64 getEpochMs() {
  return millis();
}

Progress::Progress() {}
Progress::~Progress() { destroy(); }

void Progress::update() {
  if (!_started) {
    _started = true;
    printf("\x1b[?25l");
    _hiddenCursor = true;
  }
  _render();
}

void Progress::destroy() {
  if (_started) {
    _started = false;
    int lines = (int)tasks.size();
    if (!message.isEmpty()) lines += 1;
    if (lines > 0) {
        printf("\x1b[%dB", lines);
    }
    printf("\n");
    if (_hiddenCursor) {
      printf("\x1b[?25h");
      _hiddenCursor = false;
    }
    fflush(stdout);
  }
}

usz Progress::addLinearTask(u64 total, const String& unit, const String& msg) {
  LinearTask t;
  t.totalRaw = total;
  t.unit = unit;
  t.message = msg;
  t.startTime = getEpochMs();
  t.lastUpdateTime = t.startTime;
  tasks.push(t);
  return tasks.size() - 1;
}

void Progress::updateLinearTask(usz taskIdx, u64 current, const String& msg) {
  if (taskIdx >= tasks.size()) return;
  auto& t = tasks[taskIdx];
  t.currentRaw = current;
  if (!msg.isEmpty()) t.message = msg;
  t.lastUpdateTime = getEpochMs();
}

void Progress::addLinearTaskDelta(usz taskIdx, u64 delta, const String& msg) {
  if (taskIdx >= tasks.size()) return;
  auto& t = tasks[taskIdx];
  t.currentRaw += delta;
  if (!msg.isEmpty()) t.message = msg;
  t.lastUpdateTime = getEpochMs();
}

String Progress::_formatSize(u64 bytes) {
  double val = (double)bytes;
  const char* units[] = {"B", "KB", "MB", "GB", "TB"};
  int uIdx = 0;
  while (val >= 1024.0 && uIdx < 4) {
    val /= 1024.0;
    uIdx++;
  }
  char buf[64];
  snprintf(buf, sizeof(buf), "%.1f %s", val, units[uIdx]);
  return String(buf);
}

String Progress::_formatTime(double seconds) {
  if (seconds < 0.0 || seconds > 3600.0 * 24.0 * 365.0) return "--:--";
  int h = (int)(seconds / 3600);
  int m = (int)((seconds - h * 3600) / 60);
  int s = (int)(seconds - h * 3600 - m * 60);
  char buf[64];
  if (h > 0) {
    snprintf(buf, sizeof(buf), "%02d:%02d:%02d", h, m, s);
  } else {
    snprintf(buf, sizeof(buf), "%02d:%02d", m, s);
  }
  return String(buf);
}

void Progress::_render() {
  printf("\r\x1b[J");
  if (!message.isEmpty()) {
      printf("%s\n", message.c_str());
  }

  for (usz i = 0; i < tasks.size(); ++i) {
    auto &t = tasks[i];
    if (t.startTime == 0) t.startTime = getEpochMs();
    u64 now = getEpochMs();
    double elapsed = (now - t.startTime) / 1000.0;
    if (elapsed > 0.05) {
        t.speed = (double)t.currentRaw / elapsed;
    }
    double pct = (t.totalRaw > 0) ? (double)t.currentRaw / t.totalRaw : 0.0;
    if (pct > 1.0) pct = 1.0;
    double etaVal = 0.0;
    if (t.speed > 0.0 && t.totalRaw > t.currentRaw) {
        etaVal = (double)(t.totalRaw - t.currentRaw) / t.speed;
    }

    t.current = (t.unit == "B") ? _formatSize(t.currentRaw) : String::fromNumber((long long)t.currentRaw);
    t.total = (t.unit == "B") ? _formatSize(t.totalRaw) : String::fromNumber((long long)t.totalRaw);
    t.eta = _formatTime(elapsed) + " < " + _formatTime(etaVal);

    int barWidth = 25;
    int filled = (int)(pct * barWidth);
    String filledStr;
    for (int j = 0; j < filled; ++j) filledStr += "█";
    String emptyStr;
    for (int j = filled; j < barWidth; ++j) emptyStr += "░";

    String bar = "[" + Cyan(filledStr) + Gray(emptyStr) + "]";
    String pctText = String::fromNumber((int)(pct * 100)) + "%";

    String speedText;
    if (t.speed > 0) {
        speedText = (t.unit == "B") ? (_formatSize((u64)t.speed) + "/s") : (String::fromNumber((long long)t.speed) + " " + t.unit + "/s");
    } else {
        speedText = "--/s";
    }

    printf("  %s %s | %s/%s | %s | %s\n",
           bar.c_str(),
           Bold(pctText).c_str(),
           t.current.c_str(), t.total.c_str(),
           Yellow(speedText).c_str(),
           Gray(t.eta).c_str());
  }

  int lines = (int)tasks.size();
  if (!message.isEmpty()) lines += 1;
  if (lines > 0) {
      printf("\x1b[%dA", lines);
  }
  fflush(stdout);
}

// Spinner
Spinner::~Spinner() {
  if (_running) stop();
}

void Spinner::start(const String &msg) {
  _running = true;
  _msg = msg;
  printf("\x1b[?25l");
}

void Spinner::update(const String &msg) {
  static const char *frames[] = {"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"};
  if (!msg.isEmpty()) _msg = msg;
  printf("\r\x1b[K%s %s ", Cyan(frames[_frame % 10]).c_str(), _msg.c_str());
  fflush(stdout);
  _frame++;
}

void Spinner::stop(const String &finalMsg, bool success) {
  if (!_running) return;
  _running = false;
  String icon = success ? Green("✔") : Red("✖");
  printf("\r\x1b[K%s %s\n", icon.c_str(), finalMsg.isEmpty() ? _msg.c_str() : finalMsg.c_str());
  printf("\x1b[?25h");
  fflush(stdout);
}



/**
 * @file Prompt.cpp
 * @brief Implementation of interactive terminal prompts.
 */



struct Icon {
  static constexpr const char *Success = "✔";
  static constexpr const char *Info    = "ℹ";
  static constexpr const char *Warning = "⚠";
  static constexpr const char *Error   = "✖";
  static constexpr const char *Bullet  = "•";
  static constexpr const char *Arrow   = "→";
  static constexpr const char *Sparkle = "✨";
};

static inline void Clear() { printf("\x1b[2J\x1b[H"); fflush(stdout); }
static inline void HideCursor() { printf("\x1b[?25l"); fflush(stdout); }
static inline void ShowCursor() { printf("\x1b[?25h"); fflush(stdout); }

class RawMode {
public:
  RawMode() {
    struct termios *raw = new struct termios;
    tcgetattr(STDIN_FILENO, raw);
    orig_termios = raw;
    struct termios next = *raw;
    next.c_lflag &= ~(ECHO | ICANON);
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &next);
  }
  ~RawMode() {
    struct termios *orig = (struct termios *)orig_termios;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, orig);
    delete orig;
  }
private:
  void *orig_termios;
};

String ask(const String &question, const String &defaultVal) {
  printf("%s%s ", question.c_str(),
         defaultVal.isEmpty() ? ":" : (" [" + defaultVal + "]:").c_str());
  fflush(stdout);

  char buf[1024];
  if (!fgets(buf, sizeof(buf), stdin))
    return defaultVal;

  String res(buf);
  res = res.trim();
  return res.isEmpty() ? defaultVal : res;
}

String password(const String &question) {
  String res;
  {
    RawMode raw;
    printf("%s: ", question.c_str());
    fflush(stdout);

    char c;
    while (read(STDIN_FILENO, &c, 1) == 1 && c != '\n' && c != '\r') {
      if (c == 127 || c == 8) { // Backspace
        if (res.length() > 0)
          res = res.substring(0, res.length() - 1);
      } else {
        res += c;
      }
    }
    printf("\n");
  }
  return res;
}

bool confirm(const String &question, bool defaultVal) {
  String suffix = defaultVal ? " [Y/n]" : " [y/N]";
  String res = ask(question + suffix);
  if (res.isEmpty())
    return defaultVal;
  String choice = res.toLowerCase();
  if (choice == "y" || choice == "yes")
    return true;
  if (choice == "n" || choice == "no")
    return false;
  return defaultVal;
}

usz select(const String &question, const Array<String> &options) {
  if (options.size() == 0)
    return 0;
  usz selected = 0;
  {
    RawMode raw;
    HideCursor();
    while (true) {
      printf("\r\x1b[J%s\n", Bold(question).c_str());
      for (usz i = 0; i < options.size(); ++i) {
        if (i == selected) {
          printf(" %s %s\n", Green(Icon::Arrow).c_str(),
                 Cyan(options[i]).c_str());
        } else {
          printf("   %s\n", options[i].c_str());
        }
      }

      fflush(stdout);

      char c;
      if (read(STDIN_FILENO, &c, 1) != 1)
        break;
      if (c == '\n' || c == '\r')
        break;
      if (c == '\x1b') { // Escape sequence
        char seq[2];
        if (read(STDIN_FILENO, &seq[0], 1) != 1)
          break;
        if (read(STDIN_FILENO, &seq[1], 1) != 1)
          break;
        if (seq[0] == '[') {
          if (seq[1] == 'A') { // Up
            if (selected > 0)
              selected--;
            else
              selected = options.size() - 1;
          } else if (seq[1] == 'B') { // Down
            if (selected < options.size() - 1)
              selected++;
            else
              selected = 0;
          }
        }
      }
      // Move cursor back up
      printf("\x1b[%dF", (int)options.size() + 1);
    }
    ShowCursor();
    printf("\r\x1b[J%s %s %s\n", Green(Icon::Success).c_str(), question.c_str(),
           Cyan(options[selected]).c_str());
  }
  return selected;
}

Array<usz> multiSelect(const String &question, const Array<String> &options) {
  Array<usz> results;
  if (options.size() == 0)
    return results;
  Array<bool> selected_mask;
  selected_mask.allocate(options.size());
  for (usz i = 0; i < options.size(); i++)
    selected_mask.push(false);

  usz cursor = 0;
  {
    RawMode raw;
    HideCursor();
    while (true) {
      printf("\r\x1b[J%s %s\n", Bold(question).c_str(),
             Gray("(Space to toggle, Enter to confirm)").c_str());
      for (usz i = 0; i < options.size(); ++i) {
        String checkbox = selected_mask[i] ? Green("[x]") : "[ ]";
        if (i == cursor) {
          printf(" %s %s %s\n", Cyan(Icon::Arrow).c_str(), checkbox.c_str(),
                 Cyan(options[i]).c_str());
        } else {
          printf("     %s %s\n", checkbox.c_str(), options[i].c_str());
        }
      }

      fflush(stdout);

      char c;
      if (read(STDIN_FILENO, &c, 1) != 1)
        break;
      if (c == '\n' || c == '\r')
        break;
      if (c == ' ') {
        selected_mask[cursor] = !selected_mask[cursor];
      } else if (c == '\x1b') {
        char seq[2];
        if (read(STDIN_FILENO, &seq[0], 1) != 1)
          break;
        if (read(STDIN_FILENO, &seq[1], 1) != 1)
          break;
        if (seq[0] == '[') {
          if (seq[1] == 'A') {
            if (cursor > 0)
              cursor--;
            else
              cursor = options.size() - 1;
          } else if (seq[1] == 'B') {
            if (cursor < options.size() - 1)
              cursor++;
            else
              cursor = 0;
          }
        }
      }
      printf("\x1b[%dF", (int)options.size() + 1);
    }
    ShowCursor();

    String summary;
    for (usz i = 0; i < options.size(); ++i) {
      if (selected_mask[i]) {
        results.push(i);
        if (!summary.isEmpty())
          summary += ", ";
        summary += options[i];
      }
    }
    printf("\r\x1b[J%s %s %s\n", Green(Icon::Success).c_str(), question.c_str(),
           Cyan(summary).c_str());
  }
  return results;
}
String readLine(const String &prompt, Array<String> *history) {
  if (!isatty(STDIN_FILENO)) {
    char buf[4096];
    if (!fgets(buf, sizeof(buf), stdin))
      return "\x04";
    String res(buf);
    if (res.endsWith("\n"))
      res = res.substring(0, res.length() - 1);
    if (res.endsWith("\r"))
      res = res.substring(0, res.length() - 1);
    return res;
  }

  String res;
  int cursor = 0;
  int historyIdx = history ? history->size() : 0;
  String savedCurrent;

  RawMode raw;
  while (true) {
    String suggestion;
    if (history && cursor == res.length() && !res.isEmpty()) {
      for (long long idx = (long long)history->size() - 1; idx >= 0; --idx) {
        const String& h = (*history)[idx];
        if (h.startsWith(res) && h.length() > res.length()) {
          suggestion = h.substring(res.length());
          break;
        }
      }
    }

    printf("\r\x1b[2K%s%s%s", prompt.c_str(), res.c_str(), Gray(suggestion).c_str());
    int moveBack = (int)(res.length() - cursor) + (int)suggestion.length();
    if (moveBack > 0) {
      printf("\x1b[%dD", moveBack);
    }
    fflush(stdout);

    char c;
    if (read(STDIN_FILENO, &c, 1) != 1)
      return res;

    if (c == 4) { // Ctrl+D
      if (res.isEmpty())
        return "\x04";
      continue;
    } else if (c == 3) { // Ctrl+C
      printf("\n");
      return "\x03";
    } else if (c == 23) { // Ctrl+W: delete word before cursor
      if (cursor > 0) {
        int i = cursor - 1;
        while (i > 0 && res[i] == ' ') i--;
        while (i > 0 && res[i] != ' ') i--;
        if (i < 0) i = 0;
        res = res.substring(0, i) + res.substring(cursor);
        cursor = i;
      }
    } else if (c == 21) { // Ctrl+U: delete line before cursor
      res = res.substring(cursor);
      cursor = 0;
    } else if (c == 11) { // Ctrl+K: delete line after cursor
      res = res.substring(0, cursor);
    } else if (c == 12) { // Ctrl+L: clear screen
      Clear();
    } else if (c == '\t') { // Tab: accept suggestion
      if (!suggestion.isEmpty()) {
        res += suggestion;
        cursor = res.length();
      }
    } else if (c == '\n' || c == '\r') {
      printf("\n");
      break;
    } else if (c == 127 || c == 8) { // Backspace
      if (cursor > 0) {
        res = res.substring(0, cursor - 1) + res.substring(cursor);
        cursor--;
      }
    } else if (c == '\x1b') {
      char seq0, seq1;
      if (read(STDIN_FILENO, &seq0, 1) == 1 &&
          read(STDIN_FILENO, &seq1, 1) == 1) {
        if (seq0 == '[') {
          if (seq1 == 'A') { // Up
            if (history && historyIdx > 0) {
              if (historyIdx == history->size())
                savedCurrent = res;
              historyIdx--;
              res = (*history)[historyIdx];
              cursor = res.length();
            }
          } else if (seq1 == 'B') { // Down
            if (history && historyIdx < history->size()) {
              historyIdx++;
              if (historyIdx == history->size())
                res = savedCurrent;
              else
                res = (*history)[historyIdx];
              cursor = res.length();
            }
          } else if (seq1 == 'C') { // Right
            if (cursor < res.length()) {
              cursor++;
            } else if (!suggestion.isEmpty()) {
              res += suggestion;
              cursor = res.length();
            }
          } else if (seq1 == 'D') { // Left
            if (cursor > 0)
              cursor--;
          } else if (seq1 == 'H') { // Home
            cursor = 0;
          } else if (seq1 == 'F') { // End
            cursor = res.length();
          } else if (seq1 >= '1' && seq1 <= '9') {
            char seq2;
            if (read(STDIN_FILENO, &seq2, 1) == 1) {
              if (seq2 == '~') {
                if (seq1 == '1' || seq1 == '7') cursor = 0; // Home
                else if (seq1 == '4' || seq1 == '8') cursor = res.length(); // End
                else if (seq1 == '3') { // Delete
                  if (cursor < res.length()) {
                    res = res.substring(0, cursor) + res.substring(cursor + 1);
                  }
                }
              } else if (seq2 == ';') {
                char seq3, seq4;
                if (read(STDIN_FILENO, &seq3, 1) == 1 && read(STDIN_FILENO, &seq4, 1) == 1) {
                  if (seq3 == '5') { // Ctrl
                    if (seq4 == 'C') { // Ctrl+Right
                      while (cursor < res.length() && res[cursor] == ' ') cursor++;
                      while (cursor < res.length() && res[cursor] != ' ') cursor++;
                    } else if (seq4 == 'D') { // Ctrl+Left
                      if (cursor > 0) {
                        cursor--;
                        while (cursor > 0 && res[cursor] == ' ') cursor--;
                        while (cursor > 0 && res[cursor - 1] != ' ') cursor--;
                      }
                    }
                  }
                }
              }
            }
          }
        } else if (seq0 == 'O') {
          if (seq1 == 'H') cursor = 0; // Home
          else if (seq1 == 'F') cursor = res.length(); // End
        }
      }
    } else if (c >= 32 && c <= 126) {
      char buf[2] = {c, '\0'};
      res = res.substring(0, cursor) + String(buf) + res.substring(cursor);
      cursor++;
    }
  }

  if (history && !res.isEmpty()) {
    history->push(res);
  }
  return res;
}


} // namespace Record
