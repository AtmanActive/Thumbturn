import QtQuick
import QtQuick.Controls
import QtQuick.Dialogs
import QtQuick.Layouts

Item {
    id: root

    ListModel { id: hostModel }

    // Gate state color for the page border and the Test buttons: green off,
    // orange on a timer, red with no time limit. Same values as the Gate
    // tab banner (GateTab.qml offColor/timedColor/armedColor).
    readonly property color gateColor: backend.gateMode === "permanent" ? "#7a1e1e"
                                     : backend.gateMode === "timed" ? "#b06000"
                                     : "#338217"

    property string statusMessage: ""
    property bool statusOk: true
    property string pendingHost: ""
    property string pendingHostname: ""
    property string pendingUser: ""
    property int pendingPort: 22
    property string pendingSourceIp: ""   // normalized IP limit ("" none)

    // "user@address" shown in the Send/Remove key dialogs.
    readonly property string pendingTarget: root.pendingUser + "@"
        + (root.pendingHostname.length > 0 ? root.pendingHostname : root.pendingHost)

    function setPending(row) {
        root.pendingHost = row.host.trim()
        root.pendingHostname = row.hostname.trim()
        root.pendingUser = row.user.trim()
        root.pendingPort = row.port
        root.pendingSourceIp = backend.sourceIpCheck(row.useMySourceIp).value
    }

    function loadFromBackend() {
        loadRows(JSON.parse(backend.loadHostsJson()))
        root.markSaved()
    }

    // Replace the table with rows in the loadHostsJson shape.
    function loadRows(arr) {
        hostModel.clear()
        for (var i = 0; i < arr.length; i++) {
            hostModel.append({
                selected: false,
                host: arr[i].host,
                hostname: arr[i].hostname || "",
                user: arr[i].user,
                port: arr[i].port,
                remark: arr[i].remark || "",
                enabled: arr[i].enabled,
                keyStatus: arr[i].key_status || "unknown",
                // IP limit for the key (as typed), and the one the key on
                // the remote is known to carry ("?" other options).
                useMySourceIp: arr[i].use_my_source_ip || "",
                keySourceIp: arr[i].key_source_ip || "",
                // The SSH server last read from the row's address:port
                // (read-only; kept as JSON, as ListModel roles are flat).
                sshServer: arr[i].ssh_server ? JSON.stringify(arr[i].ssh_server) : "",
                sshFor: arr[i].ssh_server ? arr[i].ssh_server.address + ":" + arr[i].ssh_server.port : "",
                sshSummary: arr[i].ssh_summary || "",
                sshDetails: arr[i].ssh_details || ""
            })
        }
    }

    // unsaved_changes: the table differs from what was last loaded or saved.
    // Only the saved fields count (not the row selection, key statuses or SSH servers), so
    // undoing an edit by hand makes the table clean again.
    property string savedSnapshot: ""
    property bool unsavedChanges: false

    function snapshotJson() {
        var rows = []
        for (var i = 0; i < hostModel.count; i++) {
            var r = hostModel.get(i)
            rows.push([r.host, r.hostname, r.user, r.port, r.remark, r.enabled, r.useMySourceIp])
        }
        return JSON.stringify(rows)
    }

    function markSaved() {
        root.savedSnapshot = snapshotJson()
        root.unsavedChanges = false
    }

    function updateUnsaved() {
        root.unsavedChanges = snapshotJson() !== root.savedSnapshot
    }

    function modelChanged() {
        root.updateSelection()
        root.updateUnsaved()
        root.updateApplied()
    }

    // appliedInSync: ~/.ssh/config holds what Apply would write for the
    // table as it is now (saved or not). Checked against the file itself,
    // so edits made to it elsewhere count too. While false, Apply blinks:
    // Test, and the AI agents, still get the old entries.
    property bool appliedInSync: true

    // Fixed widths shared by the Remotes header and rows.
    readonly property int numberWidth: 30   // the row's select toggle
    readonly property int remarkWidth: 85   // block A: Remark, then ON and Test
    readonly property int keyStatusWidth: 28

    function updateApplied() {
        root.appliedInSync = backend.hostsInSyncWithSshConfig(collectJson())
    }

    // The file can change without this page (by hand, a restore, uninstall).
    Timer {
        interval: 3000
        repeat: true
        running: true
        onTriggered: root.updateApplied()
    }

    // Selection state for Remove selected / Move up / Move down. ListModel
    // roles don't notify, so this is recounted on every model change.
    property int selectedCount: 0
    property bool canMoveUp: false
    property bool canMoveDown: false

    function updateSelection() {
        var n = 0, up = false, down = false
        for (var i = 0; i < hostModel.count; i++) {
            if (!hostModel.get(i).selected)
                continue
            n++
            if (i > 0 && !hostModel.get(i - 1).selected) up = true
            if (i < hostModel.count - 1 && !hostModel.get(i + 1).selected) down = true
        }
        root.selectedCount = n
        root.canMoveUp = up
        root.canMoveDown = down
    }

    Connections {
        target: hostModel
        function onDataChanged() { root.modelChanged() }
        function onRowsInserted() { root.modelChanged() }
        function onRowsRemoved() { root.modelChanged() }
        function onRowsMoved() { root.modelChanged() }
        function onModelReset() { root.modelChanged() }
    }

    // Move every selected row one place up (or down), past the next
    // unselected row. Selected rows keep their order among themselves, and
    // a block already at the top (or bottom) stays put.
    function moveSelectedUp() {
        for (var i = 1; i < hostModel.count; i++) {
            if (hostModel.get(i).selected && !hostModel.get(i - 1).selected)
                hostModel.move(i, i - 1, 1)
        }
    }

    function moveSelectedDown() {
        for (var i = hostModel.count - 2; i >= 0; i--) {
            if (hostModel.get(i).selected && !hostModel.get(i + 1).selected)
                hostModel.move(i, i + 1, 1)
        }
    }

    function collectJson() {
        var rows = []
        for (var i = 0; i < hostModel.count; i++) {
            var r = hostModel.get(i)
            rows.push({
                host: r.host,
                hostname: r.hostname,
                user: r.user,
                port: r.port,
                remark: r.remark,
                enabled: r.enabled,
                key_status: r.keyStatus,
                use_my_source_ip: r.useMySourceIp,
                key_source_ip: r.keySourceIp,
                ssh_server: r.sshServer ? JSON.parse(r.sshServer) : null
            })
        }
        return JSON.stringify(rows)
    }

    // Key status belongs to user@address:port (address = HostName, else Host),
    // matching Backend's HostEntry.key_target().
    function keyTarget(row) {
        var address = (row.hostname || "").trim() || (row.host || "").trim()
        return row.user.trim() + "@" + address.toLowerCase() + ":" + row.port
    }

    // The SSH server belongs to address:port, matching HostEntry.ssh_target().
    function sshTarget(row) {
        var address = (row.hostname || "").trim() || (row.host || "").trim()
        return address.toLowerCase() + ":" + row.port
    }

    // Edit a row field; when that points the row at another remote, its
    // key status no longer applies.
    function setRowField(index, role, value) {
        var before = keyTarget(hostModel.get(index))
        hostModel.setProperty(index, role, value)
        if (keyTarget(hostModel.get(index)) !== before) {
            hostModel.setProperty(index, "keyStatus", "unknown")
            hostModel.setProperty(index, "keySourceIp", "")
        }
    }

    function applyResult(result) {
        if (result.saved)
            root.markSaved()
        root.updateApplied()
        root.statusOk = result.ok
        // A message the backend already showed as a toast clears the line.
        root.statusMessage = result.toasted ? "" : result.message
    }

    Component.onCompleted: loadFromBackend()

    Connections {
        target: backend
        // A Send/Check/Remove key flow reported a definitive result: update
        // every row pointing at that remote (saved or not).
        // The public key changed: re-read each row's status for the new key
        // (unknown unless a status was saved for exactly that key).
        function onKeyFingerprintChanged() {
            for (var i = 0; i < hostModel.count; i++) {
                var r = hostModel.get(i)
                var address = (r.hostname || "").trim() || (r.host || "").trim()
                hostModel.setProperty(i, "keyStatus",
                    backend.keyStatusFor(r.user.trim(), r.port, address))
                hostModel.setProperty(i, "keySourceIp",
                    backend.keySourceIpFor(r.user.trim(), r.port, address))
            }
        }
        // A new reading of an SSH server (Check key, gate open or close):
        // every row pointing at that address:port shows it.
        function onSshServerUpdated(address, port, fieldsJson) {
            var f = JSON.parse(fieldsJson)
            var target = address + ":" + port
            for (var i = 0; i < hostModel.count; i++) {
                if (sshTarget(hostModel.get(i)) !== target)
                    continue
                hostModel.setProperty(i, "sshServer", JSON.stringify(f.ssh_server))
                hostModel.setProperty(i, "sshFor", target)
                hostModel.setProperty(i, "sshSummary", f.ssh_summary)
                hostModel.setProperty(i, "sshDetails", f.ssh_details)
            }
        }
        function onKeyStatusUpdated(user, port, address, status) {
            var target = user + "@" + address + ":" + port
            for (var i = 0; i < hostModel.count; i++) {
                if (keyTarget(hostModel.get(i)) === target)
                    hostModel.setProperty(i, "keyStatus", status)
            }
        }
        function onKeySourceIpUpdated(user, port, address, source) {
            var target = user + "@" + address + ":" + port
            for (var i = 0; i < hostModel.count; i++) {
                if (keyTarget(hostModel.get(i)) === target)
                    hostModel.setProperty(i, "keySourceIp", source)
            }
        }
    }

    // ---- Locked overlay --------------------------------------------------
    Rectangle {
        anchors.fill: parent
        color: palette.window
        opacity: backend.setupReady ? 0 : 0.92
        visible: !backend.setupReady
        z: 10
        ColumnLayout {
            anchors.centerIn: parent
            spacing: 12
            Label {
                text: qsTr("Locked")
                font.pixelSize: 22
                font.bold: true
            }
            Label {
                text: qsTr("Finish every step on the Setup tab first.\nThe Remotes tab unlocks once all checks pass.")
                horizontalAlignment: Text.AlignHCenter
                opacity: 0.8
            }
        }
    }

    // ---- Gate-state border ------------------------------------------------
    // 2 px around the whole page, in root.gateColor.
    Rectangle {
        objectName: "gateBorder"
        anchors.fill: parent
        z: 20
        color: "transparent"
        border.width: 2
        border.color: root.gateColor
    }

    ColumnLayout {
        anchors.fill: parent
        anchors.margins: 16
        spacing: 10
        enabled: backend.setupReady

        RowLayout {
            Layout.fillWidth: true
            spacing: 14

            Image {
                source: backend.tintedSvg("remotes", palette.windowText)
                sourceSize: Qt.size(64, 64)
                Layout.preferredWidth: 64
                Layout.preferredHeight: 64
                fillMode: Image.PreserveAspectFit
                Layout.alignment: Qt.AlignTop
            }
            ColumnLayout {
                Layout.fillWidth: true
                spacing: 2
                RowLayout {
                    Layout.fillWidth: true
                    spacing: 12
                    Label {
                        Layout.fillWidth: true
                        text: qsTr("SSH Remotes")
                        font.pixelSize: 18
                        font.bold: true
                        wrapMode: Text.WordWrap
                    }
                    // This machine's SSH client (read once at start), in the
                    // same short form as the SSH server column; details on hover.
                    Label {
                        id: localSshLabel
                        objectName: "localSshLabel"
                        Layout.alignment: Qt.AlignRight | Qt.AlignVCenter
                        horizontalAlignment: Text.AlignRight
                        text: qsTr("This machine: %1").arg(backend.localSshSummary)
                        opacity: 0.9
                        HoverHandler { id: localSshHover }
                        ToolTip.visible: localSshHover.hovered
                        ToolTip.delay: 300
                        ToolTip.text: backend.localSshDetails
                    }
                }
                // Rule between the title line and the text below it.
                Rectangle {
                    objectName: "titleRule"
                    Layout.fillWidth: true
                    Layout.preferredHeight: 1
                    Layout.topMargin: 2
                    Layout.bottomMargin: 4
                    color: palette.windowText
                    opacity: 0.35
                }
                Label {
                    text: qsTr("Hosts switched ON get an entry in ~/.ssh/config (click a row's number to select it). "
                               + "The existing config (if any) is merged in. "
                               + "For Thumbturn to work, the remote user@host needs to have thumbturn public key in SSH authorized_keys. "
                               + "You can use the buttons Send key, Check key and Remove key to install, verify or remove the key over SSH using remote password.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                    opacity: 0.8
                }
            }
        }

        // Rule between the page's intro and the table (as under the title).
        Rectangle {
            objectName: "tableRule"
            Layout.fillWidth: true
            Layout.preferredHeight: 1
            Layout.topMargin: 2
            Layout.bottomMargin: 2
            color: palette.windowText
            opacity: 0.35
        }

        // Each row:
        //   | # |  Remark   | B: alias, address, port, user   |
        //   |   | [ON][Test]| C: key, key buttons, SSH server |
        // "#" is the row's select toggle, spanning the row; block A has a
        // fixed width; B and C fill the rest, their text fields shrinking
        // toward their minimum on narrow windows. Hover a field for its name.
        ListView {
            id: hostList
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: hostModel
            spacing: 4

            delegate: Rectangle {
                id: rowCard
                width: hostList.width
                height: rowLayout.implicitHeight + 8
                radius: 4
                color: model.selected ? Qt.rgba(0.2, 0.5, 0.9, 0.15) : "transparent"
                border.color: Qt.rgba(0.5, 0.5, 0.5, 0.25)

                RowLayout {
                    id: rowLayout
                    anchors.fill: parent
                    anchors.margins: 4
                    spacing: 8

                    // ---- The row number: selects the row (for Remove selected,
                    // Move up and Move down) ----
                    Button {
                        objectName: "rowNumber"
                        Layout.preferredWidth: root.numberWidth
                        Layout.fillHeight: true
                        padding: 0
                        checkable: true
                        checked: model.selected
                        text: index + 1
                        font.bold: true
                        font.pixelSize: 16
                        onToggled: hostModel.setProperty(index, "selected", checked)
                        ToolTip.visible: hovered
                        ToolTip.delay: 500
                        ToolTip.text: checked ? qsTr("Selected: click to deselect this row")
                                              : qsTr("Click to select this row (for Remove selected, Move up and Move down)")
                    }
                    // ---- A: Remark, then ON and Test ----
                    ColumnLayout {
                        Layout.preferredWidth: root.remarkWidth
                        Layout.fillWidth: false  // layouts fill by default
                        spacing: 4
                        TextField {
                            Layout.fillWidth: true
                            text: model.remark
                            placeholderText: qsTr("Remark")
                            onTextEdited: hostModel.setProperty(index, "remark", text)
                            ToolTip.visible: hovered && text.length > 0
                            ToolTip.delay: 500
                            ToolTip.text: qsTr("Remark: %1").arg(text)
                        }
                        RowLayout {
                            spacing: 4
                            // On: the remote gets an entry in ~/.ssh/config (at Apply).
                            Button {
                                objectName: "onButton"
                                Layout.fillWidth: true
                                Layout.preferredWidth: 1  // ON and Test split the width
                                padding: 0
                                checkable: true
                                checked: model.enabled
                                highlighted: checked
                                text: checked ? qsTr("ON") : qsTr("OFF")
                                onToggled: hostModel.setProperty(index, "enabled", checked)
                                ToolTip.visible: hovered
                                ToolTip.delay: 500
                                ToolTip.text: checked
                                    ? qsTr("On: this remote gets an entry in ~/.ssh/config when you Apply. Click to turn it off.")
                                    : qsTr("Off: this remote gets no entry in ~/.ssh/config. Click to turn it on.")
                            }
                            Button {
                                id: testButton
                                objectName: "testButton"
                                Layout.fillWidth: true
                                Layout.preferredWidth: 1
                                padding: 0
                                text: qsTr("Test")
                                enabled: backend.setupReady
                                         && model.host.trim().length > 0
                                         && model.user.trim().length > 0
                                ToolTip.visible: hovered
                                ToolTip.text: enabled
                                    ? qsTr("Open a terminal with ssh %1@%2 (by alias, so ~/.ssh/config applies)")
                                        .arg(model.user.trim()).arg(model.host.trim())
                                    : qsTr("Fill in host and user first")
                                onClicked: backend.testConnection(model.host, model.user, model.enabled)
                                // Gate-state border drawn over the style's own button,
                                // which is left untouched. It traces the button's own
                                // outline: Plasma's Breeze style (a QStyle-painted item,
                                // no `radius`) draws it 1 px inside the button with a
                                // ~4 px corner radius (measured on Debian 13 / Plasma 6);
                                // QML styles expose their background's radius.
                                Rectangle {
                                    readonly property bool styleHasRadius: testButton.background !== null
                                                                           && testButton.background.radius !== undefined
                                    anchors.fill: parent
                                    anchors.margins: styleHasRadius ? 0 : 1
                                    z: 1
                                    radius: styleHasRadius ? testButton.background.radius : 4
                                    color: "transparent"
                                    border.width: 2
                                    border.color: root.gateColor
                                    opacity: testButton.enabled ? 1.0 : 0.4
                                }
                            }
                        }
                    }
                    // A | B rule, the height of the row.
                    Rectangle {
                        Layout.preferredWidth: 1
                        Layout.fillHeight: true
                        color: Qt.rgba(0.5, 0.5, 0.5, 0.25)
                    }

                    ColumnLayout {
                        objectName: "rowDetails"
                        Layout.fillWidth: true
                        spacing: 4
                        // A remote that is off gets no ~/.ssh/config entry:
                        // its B and C lines are dimmed (still editable).
                        opacity: model.enabled ? 1.0 : 0.5

                        // ---- B: where to connect ----
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            TextField {
                                Layout.fillWidth: true
                                Layout.preferredWidth: 160
                                Layout.minimumWidth: 90
                                text: model.host
                                ToolTip.visible: hovered
                                ToolTip.delay: 500
                                ToolTip.text: qsTr("Remote host alias. This is what your agents will use as the destination designation.")
                                placeholderText: qsTr("box1 or *.example.com")
                                onTextEdited: root.setRowField(index, "host", text.trim())
                            }
                            TextField {
                                Layout.fillWidth: true
                                Layout.preferredWidth: 180
                                Layout.minimumWidth: 100
                                text: model.hostname
                                ToolTip.visible: hovered
                                ToolTip.delay: 500
                                ToolTip.text: qsTr("Remote host address. This is the physical IP address or the DNS name of the remote.")
                                placeholderText: qsTr("192.0.2.10 (optional)")
                                onTextEdited: root.setRowField(index, "hostname", text.trim())
                            }
                            PlainSpinBox {
                                Layout.preferredWidth: 66
                                from: 1
                                to: 65535
                                value: model.port
                                editable: true
                                ToolTip.visible: hovered
                                ToolTip.delay: 500
                                ToolTip.text: qsTr("Remote host port. This is the physical TCP port to use. Default is 22, but some servers can have SSH listen on a different port.")
                                placeholderText: qsTr("22")
                                onValueModified: root.setRowField(index, "port", value)
                            }
                            TextField {
                                Layout.fillWidth: true
                                Layout.preferredWidth: 130
                                Layout.minimumWidth: 70
                                text: model.user
                                ToolTip.visible: hovered
                                ToolTip.delay: 500
                                ToolTip.text: qsTr("Remote host username")
                                placeholderText: qsTr("remote user")
                                onTextEdited: root.setRowField(index, "user", text.trim())
                            }
                            // IP limit: Send key writes it as from="...",restrict,pty.
                            TextField {
                                id: sourceIpField
                                objectName: "sourceIpField"
                                readonly property string ipError: backend.sourceIpCheck(model.useMySourceIp).error
                                Layout.fillWidth: true
                                Layout.preferredWidth: 130
                                Layout.minimumWidth: 80
                                text: model.useMySourceIp
                                placeholderText: qsTr("IP limit")
                                color: ipError.length > 0 ? "#c0392b" : palette.text
                                onTextEdited: hostModel.setProperty(index, "useMySourceIp", text)
                                ToolTip.visible: hovered
                                ToolTip.delay: 500
                                ToolTip.text: qsTr("Optionally limit the key to be valid from this source IP address only. Prevents someone that could steal your SSH keys from using them from their computer. Leave blank to make the access open to everyone, or type in the IP address that the remote will recognise you from.")
                                    + (ipError.length > 0 ? "\n\n" + qsTr("Not valid: %1").arg(ipError) : "")
                            }
                        }

                        // ---- C: what is there, and the key ----
                        RowLayout {
                            Layout.fillWidth: true
                            spacing: 8
                            // Key status: full strength when the key is known to be on
                            // the remote, nearly invisible when absent or unknown.
                            Item {
                                id: keyStatusIcon
                                objectName: "keyStatusIcon"
                                readonly property bool present: model.keyStatus === "present"
                                Layout.preferredWidth: root.keyStatusWidth
                                Layout.preferredHeight: 28
                                Image {
                                    anchors.centerIn: parent
                                    source: backend.tintedSvg("key-link", palette.windowText)
                                    sourceSize: Qt.size(16, 16)
                                    width: 16
                                    height: 16
                                    fillMode: Image.PreserveAspectFit
                                    opacity: keyStatusIcon.present ? 1.0 : 0.05
                                }
                                HoverHandler { id: keyStatusHover }
                                ToolTip.visible: keyStatusHover.hovered
                                ToolTip.text: model.keyStatus === "present"
                                    ? qsTr("Key is present on the remote")
                                    : model.keyStatus === "absent"
                                      ? qsTr("Key is not present on the remote")
                                      : qsTr("Unknown whether the key is present on the remote. Use Check key to determine.")
                            }
                            Button {
                                id: sendKeyButton
                                objectName: "sendKeyButton"
                                readonly property var ipCheck: backend.sourceIpCheck(model.useMySourceIp)
                                // The key is on the remote, but not with the IP
                                // limit in the row: sending it again updates it.
                                readonly property bool resendDue: model.keyStatus === "present"
                                                                  && ipCheck.error.length === 0
                                                                  && ipCheck.value !== model.keySourceIp
                                Layout.preferredWidth: 84
                                text: qsTr("Send key")
                                enabled: backend.setupReady
                                         && model.host.trim().length > 0
                                         && model.user.trim().length > 0
                                         && ipCheck.error.length === 0
                                ToolTip.visible: hovered && (!enabled || resendDue)
                                ToolTip.text: !enabled
                                    ? (ipCheck.error.length > 0 ? qsTr("Fix the IP limit first") : qsTr("Fill in host and user first"))
                                    : model.keySourceIp === "?"
                                      ? qsTr("Check key found the key on this remote with some other options than this row's IP limit. Send key again to update it.")
                                      : qsTr("The key on this remote has %1, but this row now says %2. Send key again to update it.")
                                          .arg(model.keySourceIp.length > 0 ? qsTr("the IP limit %1").arg(model.keySourceIp) : qsTr("no IP limit"))
                                          .arg(ipCheck.value.length > 0 ? ipCheck.value : qsTr("none"))
                                onClicked: {
                                    root.setPending(model)
                                    sendKeyDialog.open()
                                }
                                // Flashes while resendDue (drawn over the style's button).
                                Rectangle {
                                    id: sendKeyBlink
                                    objectName: "sendKeyBlink"
                                    readonly property bool styleHasRadius: sendKeyButton.background !== null
                                                                           && sendKeyButton.background.radius !== undefined
                                    anchors.fill: parent
                                    anchors.margins: styleHasRadius ? 0 : 1
                                    z: 1
                                    radius: styleHasRadius ? sendKeyButton.background.radius : 4
                                    color: palette.highlight
                                    visible: sendKeyButton.resendDue && sendKeyButton.enabled
                                    opacity: 0
                                    SequentialAnimation on opacity {
                                        running: sendKeyBlink.visible
                                        loops: Animation.Infinite
                                        NumberAnimation { from: 0.0; to: 0.55; duration: 600; easing.type: Easing.InOutQuad }
                                        NumberAnimation { from: 0.55; to: 0.0; duration: 600; easing.type: Easing.InOutQuad }
                                    }
                                }
                            }
                            Button {
                                Layout.preferredWidth: 88
                                text: qsTr("Check key")
                                enabled: backend.setupReady
                                         && model.host.trim().length > 0
                                         && model.user.trim().length > 0
                                         && sourceIpField.ipError.length === 0
                                ToolTip.visible: hovered && !enabled
                                ToolTip.text: sourceIpField.ipError.length > 0 ? qsTr("Fix the IP limit first")
                                                                               : qsTr("Fill in host and user first")
                                onClicked: {
                                    root.setPending(model)
                                    checkKeyDialog.open()
                                }
                            }
                            Button {
                                Layout.preferredWidth: 92
                                text: qsTr("Remove key")
                                enabled: backend.setupReady
                                         && model.host.trim().length > 0
                                         && model.user.trim().length > 0
                                ToolTip.visible: hovered && !enabled
                                ToolTip.text: qsTr("Fill in host and user first")
                                onClicked: {
                                    root.setPending(model)
                                    removeKeyDialog.open()
                                }
                            }
                            // SSH server of the row's address:port, as last read
                            // (Check key, gate open, gate close). Read-only; a row
                            // edited to point elsewhere shows nothing until read.
                            Label {
                                id: sshServerLabel
                                objectName: "sshServerLabel"
                                readonly property bool known: model.sshSummary.length > 0
                                                              && model.sshFor === root.sshTarget(model)
                                Layout.fillWidth: true
                                Layout.minimumWidth: 90
                                horizontalAlignment: Text.AlignRight
                                elide: Text.ElideLeft
                                text: known ? model.sshSummary : "—"
                                opacity: known ? 0.9 : 0.5
                                HoverHandler { id: sshServerHover }
                                ToolTip.visible: sshServerHover.hovered
                                ToolTip.delay: 300
                                ToolTip.text: known
                                    ? model.sshDetails
                                    : qsTr("SSH server unknown. Use the Check key button to read it.")
                            }
                        }
                    }
                }
            }
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            Button {
                text: qsTr("Add host")
                onClicked: hostModel.append({ selected: false, host: "", hostname: "", user: "", port: 22, remark: "", enabled: true, keyStatus: "unknown",
                                             useMySourceIp: "", keySourceIp: "",
                                             sshServer: "", sshFor: "", sshSummary: "", sshDetails: "" })
            }
            Button {
                objectName: "removeSelectedButton"
                text: qsTr("Remove selected")
                enabled: root.selectedCount > 0
                onClicked: {
                    for (var i = hostModel.count - 1; i >= 0; i--) {
                        if (hostModel.get(i).selected) hostModel.remove(i)
                    }
                }
            }
            Button {
                objectName: "moveUpButton"
                text: qsTr("Move up")
                enabled: root.canMoveUp
                onClicked: root.moveSelectedUp()
                ToolTip.text: qsTr("Move the selected rows up. Apply keeps the new order (in ~/.ssh/config, the first matching Host entry wins).")
                ToolTip.visible: hovered
            }
            Button {
                objectName: "moveDownButton"
                text: qsTr("Move down")
                enabled: root.canMoveDown
                onClicked: root.moveSelectedDown()
                ToolTip.text: qsTr("Move the selected rows down. Apply keeps the new order (in ~/.ssh/config, the first matching Host entry wins).")
                ToolTip.visible: hovered
            }
            Button {
                objectName: "exportButton"
                text: qsTr("Export")
                enabled: !root.unsavedChanges
                onClicked: {
                    var start = backend.exportDefaultUrl()
                    exportDialog.currentFolder = start.substring(0, start.lastIndexOf("/"))
                    exportDialog.selectedFile = start
                    exportDialog.open()
                }
                ToolTip.text: root.unsavedChanges
                    ? qsTr("Save, Apply or Cancel your changes first.")
                    : qsTr("Save the host list to a JSON file (with the SSH server of each remote, without key statuses).")
                ToolTip.visible: hovered
            }
            Button {
                objectName: "importButton"
                text: qsTr("Import")
                enabled: !root.unsavedChanges
                onClicked: {
                    var start = backend.exportDefaultUrl()
                    importDialog.currentFolder = start.substring(0, start.lastIndexOf("/"))
                    importDialog.open()
                }
                ToolTip.text: root.unsavedChanges
                    ? qsTr("Save, Apply or Cancel your changes first.")
                    : qsTr("Replace the table with the hosts from a JSON file. Nothing is saved until you click Save or Apply; Cancel brings back the saved list.")
                ToolTip.visible: hovered
            }
            Item { Layout.fillWidth: true }
            Button {
                objectName: "cancelButton"
                text: qsTr("Cancel")
                enabled: root.unsavedChanges
                onClicked: {
                    loadFromBackend()
                    root.statusOk = true
                    root.statusMessage = ""
                    backend.toast(qsTr("Changes discarded."))  // emits Backend.toast
                }
            }
            Button {
                objectName: "saveButton"
                text: qsTr("Save")
                enabled: root.unsavedChanges
                onClicked: applyResult(backend.saveHosts(collectJson()))
                ToolTip.text: qsTr("Save the changes to disk, without applying to your ~/.ssh/config")
                ToolTip.visible: hovered
            }
            Button {
                id: applyButton
                objectName: "applyButton"
                text: qsTr("Apply")
                highlighted: true
                onClicked: applyResult(backend.applyHosts(collectJson()))
                ToolTip.text: root.appliedInSync
                    ? qsTr("Save the changes to disk and apply them to your ~/.ssh/config")
                    : qsTr("Not applied yet: your ~/.ssh/config does not match this table.")
                ToolTip.visible: hovered
                // Blinks while ~/.ssh/config and the table differ. Drawn over
                // the style's own button (as the Test button's border).
                Rectangle {
                    id: applyBlink
                    objectName: "applyBlink"
                    readonly property bool styleHasRadius: applyButton.background !== null
                                                           && applyButton.background.radius !== undefined
                    anchors.fill: parent
                    anchors.margins: styleHasRadius ? 0 : 1
                    z: 1
                    radius: styleHasRadius ? applyButton.background.radius : 4
                    color: palette.highlight
                    border.width: 2
                    border.color: palette.highlight
                    visible: !root.appliedInSync
                    opacity: 0
                    SequentialAnimation on opacity {
                        running: applyBlink.visible
                        loops: Animation.Infinite
                        NumberAnimation { from: 0.0; to: 0.55; duration: 600; easing.type: Easing.InOutQuad }
                        NumberAnimation { from: 0.55; to: 0.0; duration: 600; easing.type: Easing.InOutQuad }
                    }
                }
            }
        }

        Label {
            Layout.fillWidth: true
            wrapMode: Text.WordWrap
            text: root.statusMessage
            color: root.statusOk ? palette.text : "#c0392b"
            visible: text.length > 0
        }
    }

    FileDialog {
        id: exportDialog
        objectName: "exportDialog"
        title: qsTr("Export remotes")
        fileMode: FileDialog.SaveFile
        defaultSuffix: "json"
        nameFilters: [qsTr("JSON files (*.json)"), qsTr("All files (*)")]
        onAccepted: root.applyResult(backend.exportHosts(selectedFile.toString()))
    }

    FileDialog {
        id: importDialog
        objectName: "importDialog"
        title: qsTr("Import remotes")
        fileMode: FileDialog.OpenFile
        nameFilters: [qsTr("JSON files (*.json)"), qsTr("All files (*)")]
        onAccepted: root.importFrom(selectedFile.toString())
    }

    // Replace the table with an imported list; it stays unsaved until
    // Save or Apply (Cancel reloads the saved list).
    function importFrom(url) {
        var result = backend.importHosts(url)
        if (result.ok)
            loadRows(JSON.parse(result.rows))
        applyResult(result)
    }

    // Confirmation dialog shared by Send key / Remove key.
    component KeyActionDialog: Dialog {
        id: dlg
        property string confirmText: qsTr("Continue")
        property bool destructive: false
        property alias bodyText: body.text

        modal: true
        width: 440
        x: Math.round((parent.width - width) / 2)
        y: Math.round((parent.height - height) / 2)

        footer: DialogButtonBox {
            Button {
                id: confirmButton
                objectName: "confirmButton"
                text: dlg.confirmText
                highlighted: !dlg.destructive
                DialogButtonBox.buttonRole: DialogButtonBox.AcceptRole
            }
            Button {
                objectName: "cancelButton"
                text: qsTr("Cancel")
                DialogButtonBox.buttonRole: DialogButtonBox.RejectRole
            }
        }

        // Destructive actions get a red button. Only the background and text
        // are replaced; size and padding stay the style's own, so the button
        // lines up with Cancel (a custom contentItem with anchors broke that).
        Binding {
            when: dlg.destructive
            target: confirmButton
            property: "background"
            value: Rectangle {
                implicitWidth: 80
                implicitHeight: 32
                radius: 3
                color: confirmButton.down ? "#992d22"
                     : confirmButton.hovered ? "#d64535" : "#c0392b"
                border.width: confirmButton.visualFocus ? 2 : 0
                border.color: palette.highlight
            }
        }
        Binding {
            when: dlg.destructive
            target: confirmButton
            property: "contentItem"
            value: Label {
                text: confirmButton.text
                font: confirmButton.font
                color: "white"
                horizontalAlignment: Text.AlignHCenter
                verticalAlignment: Text.AlignVCenter
                elide: Text.ElideRight
            }
        }

        Label {
            id: body
            width: parent.width
            wrapMode: Text.WordWrap
        }
    }

    KeyActionDialog {
        id: sendKeyDialog
        objectName: "sendKeyDialog"
        title: qsTr("Send public key?")
        confirmText: qsTr("Send")
        bodyText: (root.pendingSourceIp.length > 0
            ? qsTr("This puts this machine's Thumbturn public key in ~/.ssh/authorized_keys of remote %1, valid only for connections from %2.").arg(root.pendingTarget).arg(root.pendingSourceIp)
            : qsTr("This puts this machine's Thumbturn public key in ~/.ssh/authorized_keys of remote %1, with no IP limit.").arg(root.pendingTarget))
            + " " + qsTr("If it is already there exactly so, nothing changes; a line for this key with other options is replaced (backup: ~/.ssh/authorized_keys.thumbturn-bak). Other keys in that file are left untouched.\n\nAfterwards, SSH connections to that account work without a password, but only while the gate is armed.\n\nYou will need the SSH password for that account in the terminal that will open next. Continue?")
        onAccepted: backend.sendPublicKey(root.pendingHost, root.pendingUser, root.pendingPort, root.pendingHostname, root.pendingSourceIp)
    }

    KeyActionDialog {
        id: checkKeyDialog
        objectName: "checkKeyDialog"
        title: qsTr("Check public key?")
        confirmText: qsTr("Check")
        bodyText: qsTr("This connects to remote %1 over SSH and checks whether this machine's Thumbturn public key (its exact key type and contents) is listed in ~/.ssh/authorized_keys there, and whether it carries the row's IP limit (or none, if the row has none). It also reads which SSH server the remote runs (shown in the SSH server column). Nothing on the remote is changed.\n\nThe result is shown in the terminal that opens, where you may need the SSH password for that account. Continue?")
            .arg(root.pendingTarget)
        onAccepted: backend.checkPublicKey(root.pendingHost, root.pendingUser, root.pendingPort, root.pendingHostname, root.pendingSourceIp)
    }

    KeyActionDialog {
        id: removeKeyDialog
        objectName: "removeKeyDialog"
        title: qsTr("Remove public key?")
        confirmText: qsTr("Remove")
        destructive: true
        bodyText: qsTr("This removes this machine's Thumbturn public key from remote %1. Other keys in that file are left untouched, and a backup is kept on the remote as ~/.ssh/authorized_keys.thumbturn-bak.\n\nYou will need the SSH password for that account in the terminal that will open next. Continue?")
            .arg(root.pendingTarget)
        onAccepted: backend.removePublicKey(root.pendingHost, root.pendingUser, root.pendingPort, root.pendingHostname)
    }
}
