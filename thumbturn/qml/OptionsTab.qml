import QtQuick
import QtQuick.Controls
import QtQuick.Layouts

Item {
    id: root

    Flickable {
        anchors.fill: parent
        clip: true
        contentWidth: width
        contentHeight: content.implicitHeight

        ColumnLayout {
            id: content
            width: parent.width
            spacing: 12

            Item { Layout.preferredHeight: 4 }

            RowLayout {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                spacing: 14

                Image {
                    source: backend.tintedSvg("options", palette.windowText)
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
                        text: qsTr("Options")
                        font.pixelSize: 20
                        font.bold: true
                        wrapMode: Text.WordWrap
                    }
                    Label {
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        opacity: 0.8
                        text: qsTr("Changes are saved immediately.")
                    }
                }
            }

            // --- Startup ---------------------------------------------------
            GroupBox {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                title: qsTr("Startup")

                ColumnLayout {
                    width: parent.width
                    spacing: 10

                    CheckBox {
                        id: autostartCheck
                        text: qsTr("Start Thumbturn on login")
                        checked: backend.optionsAutostart
                        onToggled: backend.setOptionsAutostart(checked)
                    }
                    Label {
                        Layout.leftMargin: 28
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        text: qsTr("Writes ~/.config/autostart/thumbturn.desktop when enabled.")
                    }

                    RowLayout {
                        spacing: 12
                        Label { Layout.preferredWidth: 170; text: qsTr("Window on start:") }
                        ComboBox {
                            Layout.preferredWidth: 220
                            model: [qsTr("Hidden to tray"), qsTr("Minimized"), qsTr("Shown")]
                            currentIndex: backend.optionsWindowState === "minimized" ? 1
                                        : backend.optionsWindowState === "shown" ? 2 : 0
                            onActivated: backend.setOptionsWindowState(["tray", "minimized", "shown"][currentIndex])
                        }
                    }

                    RowLayout {
                        spacing: 12
                        Label { Layout.preferredWidth: 170; text: qsTr("Default tab on start:") }
                        ComboBox {
                            Layout.preferredWidth: 220
                            model: [qsTr("Remotes"), qsTr("Gate")]
                            currentIndex: backend.optionsDefaultTab === "gate" ? 1 : 0
                            onActivated: backend.setOptionsDefaultTab(currentIndex === 1 ? "gate" : "remotes")
                        }
                    }
                    Label {
                        Layout.leftMargin: 182
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        text: qsTr("Until Setup is complete, Thumbturn always starts on the Setup tab.")
                    }
                }
            }

            // --- Appearance -------------------------------------------------
            GroupBox {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                title: qsTr("Appearance")

                ColumnLayout {
                    width: parent.width
                    spacing: 10

                    RowLayout {
                        spacing: 12
                        Label { Layout.preferredWidth: 170; text: qsTr("Color scheme:") }
                        ComboBox {
                            Layout.preferredWidth: 220
                            model: [qsTr("System"), qsTr("Light"), qsTr("Dark")]
                            currentIndex: backend.optionsColorScheme === "light" ? 1
                                        : backend.optionsColorScheme === "dark" ? 2 : 0
                            onActivated: backend.setOptionsColorScheme(["system", "light", "dark"][currentIndex])
                        }
                    }

                    RowLayout {
                        spacing: 12
                        Label { Layout.preferredWidth: 170; text: qsTr("Interface zoom:") }
                        ComboBox {
                            id: zoomCombo
                            Layout.preferredWidth: 220
                            model: ["/4", "/2", "1:1", "x2", "x4"]
                            currentIndex: zoomIndex(backend.optionsZoom)
                            function zoomIndex(zoom) {
                                if (Math.abs(zoom - 0.25) < 1e-9) return 0
                                if (Math.abs(zoom - 0.5) < 1e-9) return 1
                                if (Math.abs(zoom - 2.0) < 1e-9) return 3
                                if (Math.abs(zoom - 4.0) < 1e-9) return 4
                                return 2
                            }
                            onActivated: backend.setOptionsZoom([0.25, 0.5, 1.0, 2.0, 4.0][currentIndex])
                        }
                    }
                    Label {
                        Layout.leftMargin: 182
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        text: qsTr("Applies after restart.")
                    }
                }
            }

            // --- Sounds -----------------------------------------------------
            GroupBox {
                Layout.fillWidth: true
                Layout.leftMargin: 16
                Layout.rightMargin: 16
                title: qsTr("Sounds")

                ColumnLayout {
                    width: parent.width
                    spacing: 10

                    CheckBox {
                        id: soundCheck
                        objectName: "soundCheck"
                        text: qsTr("Play a sound when the gate is armed or disarmed")
                        checked: backend.optionsSoundEnabled
                        onToggled: backend.setOptionsSoundEnabled(checked)
                    }
                    Label {
                        Layout.leftMargin: 28
                        Layout.fillWidth: true
                        wrapMode: Text.WordWrap
                        opacity: 0.7
                        text: qsTr("Also when the gate changes outside this window: from the tray, a terminal, or when the timer runs out.")
                    }

                    RowLayout {
                        spacing: 12
                        enabled: soundCheck.checked
                        Label { Layout.preferredWidth: 170; text: qsTr("Volume:") }
                        Slider {
                            id: volumeSlider
                            objectName: "volumeSlider"
                            Layout.preferredWidth: 220
                            from: 0
                            to: 100
                            stepSize: 1
                            snapMode: Slider.SnapAlways
                            value: backend.optionsSoundVolume
                            // Save and play a preview once the slider rests
                            // (mouse or keyboard).
                            onMoved: volumeTimer.restart()
                            Timer {
                                id: volumeTimer
                                interval: 350
                                onTriggered: {
                                    backend.setOptionsSoundVolume(Math.round(volumeSlider.value))
                                    backend.previewGateSound(true)
                                }
                            }
                        }
                        Label {
                            Layout.preferredWidth: 44
                            text: qsTr("%1 %").arg(Math.round(volumeSlider.value))
                        }
                        Button {
                            text: qsTr("Play armed")
                            onClicked: backend.previewGateSound(true)
                        }
                        Button {
                            text: qsTr("Play disarmed")
                            onClicked: backend.previewGateSound(false)
                        }
                    }
                }
            }

            Item { Layout.preferredHeight: 12 }
        }
    }
}
