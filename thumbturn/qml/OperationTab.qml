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

    // "user@address" shown in the Send/Remove key dialogs.
    readonly property string pendingTarget: root.pendingUser + "@"
        + (root.pendingHostname.length > 0 ? root.pendingHostname : root.pendingHost)

    function setPending(row) {
        root.pendingHost = row.host.trim()
        root.pendingHostname = row.hostname.trim()
        root.pendingUser = row.user.trim()
        root.pendingPort = row.port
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
                keyStatus: arr[i].key_status || "unknown"
            })
        }
    }

    // unsaved_changes: the table differs from what was last loaded or saved.
    // Only the saved fields count (not the Sel ticks or key statuses), so
    // undoing an edit by hand makes the table clean again.
    property string savedSnapshot: ""
    property bool unsavedChanges: false

    function snapshotJson() {
        var rows = []
        for (var i = 0; i < hostModel.count; i++) {
            var r = hostModel.get(i)
            rows.push([r.host, r.hostname, r.user, r.port, r.remark, r.enabled])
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
                key_status: r.keyStatus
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

    // Edit a row field; when that points the row at another remote, its
    // key status no longer applies.
    function setRowField(index, role, value) {
        var before = keyTarget(hostModel.get(index))
        hostModel.setProperty(index, role, value)
        if (keyTarget(hostModel.get(index)) !== before)
            hostModel.setProperty(index, "keyStatus", "unknown")
    }

    function applyResult(result) {
        if (result.saved)
            root.markSaved()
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
            }
        }
        function onKeyStatusUpdated(user, port, address, status) {
            var target = user + "@" + address + ":" + port
            for (var i = 0; i < hostModel.count; i++) {
                if (keyTarget(hostModel.get(i)) === target)
                    hostModel.setProperty(i, "keyStatus", status)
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
                Label {
                    Layout.fillWidth: true
                    text: qsTr("SSH hosts")
                    font.pixelSize: 18
                    font.bold: true
                    wrapMode: Text.WordWrap
                }
                Label {
                    text: qsTr("Hosts that have “on” ticked will get an entry in ~/.ssh/config. "
                               + "The existing config (if any) is merged in. "
                               + "For Thumbturn to work, the remote user@host needs to have thumbturn public key in SSH authorized_keys. "
                               + "You can use the buttons Send key, Check key and Remove key to install, verify or remove the key over SSH using remote password.")
                    wrapMode: Text.WordWrap
                    Layout.fillWidth: true
                    opacity: 0.8
                }
            }
        }

        // Table header
        // Column widths are shared by the header and the rows (keep in sync):
        // the four text columns shrink toward their minimum on narrow
        // windows; everything else has a fixed width. The header gets the
        // rows' 4px inner margin so the columns line up.
        RowLayout {
            Layout.fillWidth: true
            Layout.leftMargin: 4
            Layout.rightMargin: 4
            spacing: 8
            Label { Layout.preferredWidth: 34; text: qsTr("Sel") }
            Label { Layout.preferredWidth: 40; text: qsTr("On") }
            Label { Layout.fillWidth: true; Layout.preferredWidth: 160; Layout.minimumWidth: 90; elide: Text.ElideRight; text: qsTr("Host alias"); font.bold: true }
            Label { Layout.fillWidth: true; Layout.preferredWidth: 180; Layout.minimumWidth: 100; elide: Text.ElideRight; text: qsTr("Host address"); font.bold: true }
            Label { Layout.fillWidth: true; Layout.preferredWidth: 130; Layout.minimumWidth: 70; elide: Text.ElideRight; text: qsTr("Username"); font.bold: true }
            Label { Layout.preferredWidth: 66; text: qsTr("Port"); font.bold: true }
            Label { Layout.fillWidth: true; Layout.preferredWidth: 160; Layout.minimumWidth: 60; elide: Text.ElideRight; text: qsTr("Remark"); font.bold: true }
            // Spacer over the key-status icon and the Send / Check / Remove key
            // and Test buttons (widths + spacing).
            Item { Layout.preferredWidth: 28 + 84 + 88 + 92 + 56 + 4 * 8 }
        }

        ListView {
            id: hostList
            Layout.fillWidth: true
            Layout.fillHeight: true
            clip: true
            model: hostModel
            spacing: 4

            delegate: Rectangle {
                width: hostList.width
                height: 44
                radius: 4
                color: model.selected ? Qt.rgba(0.2, 0.5, 0.9, 0.15) : "transparent"
                border.color: Qt.rgba(0.5, 0.5, 0.5, 0.25)

                RowLayout {
                    anchors.fill: parent
                    anchors.margins: 4
                    spacing: 8

                    CheckBox {
                        Layout.preferredWidth: 34
                        checked: model.selected
                        onToggled: hostModel.setProperty(index, "selected", checked)
                    }
                    CheckBox {
                        Layout.preferredWidth: 40
                        checked: model.enabled
                        onToggled: hostModel.setProperty(index, "enabled", checked)
                    }
                    TextField {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 160
                        Layout.minimumWidth: 90
                        text: model.host
                        placeholderText: qsTr("box1 or *.example.com")
                        onTextEdited: root.setRowField(index, "host", text.trim())
                    }
                    TextField {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 180
                        Layout.minimumWidth: 100
                        text: model.hostname
                        placeholderText: qsTr("192.0.2.10 (optional)")
                        onTextEdited: root.setRowField(index, "hostname", text.trim())
                    }
                    TextField {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 130
                        Layout.minimumWidth: 70
                        text: model.user
                        placeholderText: qsTr("remote user")
                        onTextEdited: root.setRowField(index, "user", text.trim())
                    }
                    PlainSpinBox {
                        Layout.preferredWidth: 66
                        from: 1
                        to: 65535
                        value: model.port
                        editable: true
                        onValueModified: root.setRowField(index, "port", value)
                    }
                    TextField {
                        Layout.fillWidth: true
                        Layout.preferredWidth: 160
                        Layout.minimumWidth: 60
                        text: model.remark
                        placeholderText: qsTr("remark (optional)")
                        onTextEdited: hostModel.setProperty(index, "remark", text)
                    }
                    // Key status: full strength when the key is known to be on
                    // the remote, nearly invisible when absent or unknown.
                    Item {
                        id: keyStatusIcon
                        objectName: "keyStatusIcon"
                        readonly property bool present: model.keyStatus === "present"
                        Layout.preferredWidth: 28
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
                            ? qsTr("Key is present on this remote")
                            : model.keyStatus === "absent"
                              ? qsTr("Key is not present on this remote")
                              : qsTr("Unknown whether the key is present on this remote — use Check key")
                    }
                    Button {
                        Layout.preferredWidth: 84
                        text: qsTr("Send key")
                        enabled: backend.setupReady
                                 && model.host.trim().length > 0
                                 && model.user.trim().length > 0
                        ToolTip.visible: hovered && !enabled
                        ToolTip.text: qsTr("Fill in host and user first")
                        onClicked: {
                            root.setPending(model)
                            sendKeyDialog.open()
                        }
                    }
                    Button {
                        Layout.preferredWidth: 88
                        text: qsTr("Check key")
                        enabled: backend.setupReady
                                 && model.host.trim().length > 0
                                 && model.user.trim().length > 0
                        ToolTip.visible: hovered && !enabled
                        ToolTip.text: qsTr("Fill in host and user first")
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
                    Button {
                        id: testButton
                        objectName: "testButton"
                        Layout.preferredWidth: 56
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
        }

        RowLayout {
            Layout.fillWidth: true
            spacing: 8
            Button {
                text: qsTr("Add host")
                onClicked: hostModel.append({ selected: false, host: "", hostname: "", user: "", port: 22, remark: "", enabled: true, keyStatus: "unknown" })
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
                ToolTip.text: qsTr("Move the selected rows up. Save or Apply keeps the new order (in ~/.ssh/config, the first matching Host entry wins).")
                ToolTip.visible: hovered
            }
            Button {
                objectName: "moveDownButton"
                text: qsTr("Move down")
                enabled: root.canMoveDown
                onClicked: root.moveSelectedDown()
                ToolTip.text: qsTr("Move the selected rows down. Save or Apply keeps the new order (in ~/.ssh/config, the first matching Host entry wins).")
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
                    : qsTr("Save the host list to a JSON file (without key statuses).")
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
                objectName: "applyButton"
                text: qsTr("Apply")
                highlighted: true
                onClicked: applyResult(backend.applyHosts(collectJson()))
                ToolTip.text: qsTr("Save the changes to disk and apply them to your ~/.ssh/config")
                ToolTip.visible: hovered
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
        bodyText: qsTr("This adds this machine's Thumbturn public key to ~/.ssh/authorized_keys of remote %1, unless it is already there (it is never added twice). Existing keys in that file are left untouched.\n\nAfterwards, SSH connections to that account work without a password, but only while the gate is armed.\n\nYou will need the SSH password for that account in the terminal that will open next. Continue?")
            .arg(root.pendingTarget)
        onAccepted: backend.sendPublicKey(root.pendingHost, root.pendingUser, root.pendingPort, root.pendingHostname)
    }

    KeyActionDialog {
        id: checkKeyDialog
        objectName: "checkKeyDialog"
        title: qsTr("Check public key?")
        confirmText: qsTr("Check")
        bodyText: qsTr("This connects to remote %1 over SSH and checks whether this machine's Thumbturn public key (its exact key type and contents) is listed in ~/.ssh/authorized_keys there. Nothing on the remote is changed.\n\nThe result is shown in the terminal that opens, where you may need the SSH password for that account. Continue?")
            .arg(root.pendingTarget)
        onAccepted: backend.checkPublicKey(root.pendingHost, root.pendingUser, root.pendingPort, root.pendingHostname)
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
