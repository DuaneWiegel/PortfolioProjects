/*
 * Telekilo for BlackBerry OS 4.1+ / MIDP 2.0 / CLDC 1.1 (2006 hardware).
 *
 * The device is a terminal: the companion bridge holds the ratchet state and
 * keys, this MIDlet speaks a tiny line protocol over a socket, renders text,
 * and stores the handle plus the last messages in RMS.
 */

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

import javax.microedition.io.Connector;
import javax.microedition.io.StreamConnection;
import javax.microedition.lcdui.Command;
import javax.microedition.lcdui.CommandListener;
import javax.microedition.lcdui.Display;
import javax.microedition.lcdui.Displayable;
import javax.microedition.lcdui.Form;
import javax.microedition.lcdui.List;
import javax.microedition.lcdui.StringItem;
import javax.microedition.lcdui.TextBox;
import javax.microedition.lcdui.TextField;
import javax.microedition.midlet.MIDlet;
import javax.microedition.rms.RecordStore;

public class TelekiloMidlet extends MIDlet implements CommandListener, Runnable {

    private static final String RECORD_STORE = "telekilo";
    private static final String DEFAULT_BRIDGE = "socket://127.0.0.1:7100";
    private static final int MAX_MESSAGES = 40;

    private Display display;
    private List messageList;
    private TextBox composeBox;
    private Form statusForm;

    private final String[] messages = new String[MAX_MESSAGES];
    private int messageCount = 0;

    private String deviceHandle = "";
    private String bridgeUrl = DEFAULT_BRIDGE;

    private StreamConnection connection;
    private InputStream input;
    private OutputStream output;
    private Thread reader;
    private volatile boolean running = false;

    private Command sendCommand;
    private Command refreshCommand;
    private Command backCommand;
    private Command quitCommand;

    protected void startApp() {
        display = Display.getDisplay(this);
        sendCommand = new Command("Send", Command.OK, 1);
        refreshCommand = new Command("Refresh", Command.SCREEN, 2);
        backCommand = new Command("Back", Command.BACK, 1);
        quitCommand = new Command("Quit", Command.EXIT, 1);

        messageList = new List("Telekilo", List.IMPLICIT);
        messageList.addCommand(sendCommand);
        messageList.addCommand(refreshCommand);
        messageList.addCommand(quitCommand);
        messageList.setCommandListener(this);

        composeBox = new TextBox("Message", "", 480, TextField.ANY);
        composeBox.addCommand(sendCommand);
        composeBox.addCommand(backCommand);
        composeBox.setCommandListener(this);

        statusForm = new Form("Telekilo status");
        statusForm.addCommand(backCommand);
        statusForm.setCommandListener(this);

        loadState();
        addMessage("telekilo 2006 edition");
        addMessage("bridge: " + bridgeUrl);
        if (!deviceHandle.equals("")) {
            addMessage("handle: " + deviceHandle);
        }
        display.setCurrent(messageList);
        connect();
    }

    protected void pauseApp() {
    }

    protected void destroyApp(boolean unconditional) {
        running = false;
        try {
            if (output != null) {
                output.write("BYE\n".getBytes());
                output.flush();
            }
            if (connection != null) {
                connection.close();
            }
        } catch (IOException ignored) {
        }
        saveState();
    }

    private void connect() {
        if (running) {
            return;
        }
        running = true;
        reader = new Thread(this);
        reader.start();
    }

    public void run() {
        try {
            connection = (StreamConnection) Connector.open(bridgeUrl);
            input = connection.openInputStream();
            output = connection.openOutputStream();
            writeLine("HELLO blackberry8700");
            String line;
            while (running && (line = readLine()) != null) {
                handleLine(line);
            }
        } catch (IOException error) {
            addMessage("bridge offline: " + error.getMessage());
            running = false;
        } finally {
            running = false;
        }
        display.setCurrent(messageList);
    }

    private synchronized void writeLine(String line) throws IOException {
        if (output == null) {
            throw new IOException("not connected");
        }
        output.write((line + "\n").getBytes());
        output.flush();
    }

    private String readLine() throws IOException {
        if (input == null) {
            return null;
        }
        StringBuffer buffer = new StringBuffer();
        int value;
        while ((value = input.read()) != -1) {
            if (value == '\n') {
                break;
            }
            if (value != '\r' && buffer.length() < 480) {
                buffer.append((char) value);
            }
        }
        if (value == -1 && buffer.length() == 0) {
            return null;
        }
        return buffer.toString();
    }

    private void handleLine(String line) {
        if (line.startsWith("READY ")) {
            deviceHandle = line.substring(6).trim();
            saveState();
            addMessage("handle: " + deviceHandle);
        } else if (line.startsWith("MSG ")) {
            String body = line.substring(4);
            String peer = body;
            String text = "";
            int space = body.indexOf(' ');
            if (space > 0) {
                peer = body.substring(0, space);
                text = body.substring(space + 1);
            }
            addMessage(peer.substring(0, peer.length() < 6 ? peer.length() : 6) + ": " + text);
        } else if (line.equals("OK")) {
            addMessage("sent");
        } else if (line.equals("PONG")) {
            addMessage("bridge alive");
        } else if (line.startsWith("ERR")) {
            addMessage(line);
        }
    }

    private void addMessage(String text) {
        for (int i = MAX_MESSAGES - 1; i > 0; i--) {
            messages[i] = messages[i - 1];
        }
        messages[0] = text;
        if (messageCount < MAX_MESSAGES) {
            messageCount++;
        }
        refreshList();
    }

    private void refreshList() {
        messageList.deleteAll();
        for (int i = 0; i < messageCount; i++) {
            if (messages[i] != null) {
                messageList.append(messages[i], null);
            }
        }
    }

    private void sendText(String text) throws IOException {
        String target = "";
        for (int i = 0; i < messageCount; i++) {
            String entry = messages[i];
            if (entry != null && entry.startsWith("handle: ")) {
                target = entry.substring(8).trim();
                break;
            }
        }
        if (target.length() != 20) {
            addMessage("send needs a peer handle");
            return;
        }
        writeLine("SEND " + target + " " + text);
        addMessage("> " + text);
    }

    private void loadState() {
        try {
            RecordStore store = RecordStore.openRecordStore(RECORD_STORE, true);
            if (store.getNumRecords() > 0) {
                byte[] raw = store.getRecord(1);
                String packed = new String(raw);
                int split = packed.indexOf('|');
                if (split > 0) {
                    bridgeUrl = packed.substring(0, split);
                    deviceHandle = packed.substring(split + 1);
                }
            }
            store.closeRecordStore();
        } catch (Exception ignored) {
        }
    }

    private void saveState() {
        try {
            RecordStore store = RecordStore.openRecordStore(RECORD_STORE, true);
            byte[] raw = (bridgeUrl + "|" + deviceHandle).getBytes();
            if (store.getNumRecords() == 0) {
                store.addRecord(raw, 0, raw.length);
            } else {
                store.setRecord(1, raw, 0, raw.length);
            }
            store.closeRecordStore();
        } catch (Exception ignored) {
        }
    }

    public void commandAction(Command command, Displayable screen) {
        if (command == sendCommand) {
            if (screen == composeBox) {
                String text = composeBox.getString();
                composeBox.setString("");
                if (text.length() > 0) {
                    try {
                        sendText(text);
                    } catch (IOException error) {
                        addMessage("send failed: " + error.getMessage());
                    }
                }
                display.setCurrent(messageList);
            } else {
                display.setCurrent(composeBox);
            }
        } else if (command == refreshCommand) {
            try {
                writeLine("PING");
            } catch (IOException error) {
                addMessage("reconnecting");
                running = false;
                connect();
            }
        } else if (command == backCommand) {
            display.setCurrent(messageList);
        } else if (command == quitCommand) {
            destroyApp(true);
            notifyDestroyed();
        }
    }
}
