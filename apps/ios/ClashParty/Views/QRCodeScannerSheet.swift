import AVFoundation
import SwiftUI

struct QRCodeScannerSheet: View {
  let onScanned: (String) -> Void
  let onCancel: () -> Void

  @State private var manualURI: String = ""
  @State private var cameraError: String?

  var body: some View {
    NavigationStack {
      VStack(spacing: 16) {
        ZStack {
          if let cameraError {
            VStack(spacing: 10) {
              Image(systemName: "camera.fill")
                .font(.largeTitle)
                .foregroundStyle(.secondary)
              Text(cameraError)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal)
            }
            .frame(maxWidth: .infinity)
            .frame(height: 280)
            .background(Color(.secondarySystemBackground), in: RoundedRectangle(cornerRadius: 18))
          } else {
            QRCameraPreviewView(
              onCodeDetected: { code in
                onScanned(code)
              },
              onFailure: { message in
                cameraError = message
              }
            )
            .frame(maxWidth: .infinity)
            .frame(height: 280)
            .clipShape(RoundedRectangle(cornerRadius: 18))
            .overlay(
              RoundedRectangle(cornerRadius: 18)
                .stroke(Color.accentColor.opacity(0.6), lineWidth: 2)
            )
          }
        }

        Text("扫描桌面端 Clash Party 生成的 90 秒一次性局域网同步二维码，即可增量合并节点与策略组，不覆盖手机端防泄漏规则。")
          .font(.footnote)
          .foregroundStyle(.secondary)
          .multilineTextAlignment(.center)

        Divider()

        VStack(alignment: .leading, spacing: 8) {
          Text("或粘贴同步链接")
            .font(.caption.weight(.semibold))
            .foregroundStyle(.secondary)
          HStack(spacing: 8) {
            TextField("clashparty-sync://v1?...", text: $manualURI)
              .textFieldStyle(.roundedBorder)
              .textInputAutocapitalization(.never)
              .autocorrectionDisabled()
            Button("拉取") {
              let trimmed = manualURI.trimmingCharacters(in: .whitespacesAndNewlines)
              if !trimmed.isEmpty {
                onScanned(trimmed)
              }
            }
            .buttonStyle(.borderedProminent)
            .disabled(manualURI.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
          }
        }

        Spacer()
      }
      .padding()
      .navigationTitle("扫码局域网同步")
      .navigationBarTitleDisplayMode(.inline)
      .toolbar {
        ToolbarItem(placement: .cancellationAction) {
          Button("取消", action: onCancel)
        }
      }
    }
  }
}

private struct QRCameraPreviewView: UIViewControllerRepresentable {
  let onCodeDetected: (String) -> Void
  let onFailure: (String) -> Void

  func makeUIViewController(context: Context) -> QRScannerViewController {
    let vc = QRScannerViewController()
    vc.onCodeDetected = onCodeDetected
    vc.onFailure = onFailure
    return vc
  }

  func updateUIViewController(_ uiViewController: QRScannerViewController, context: Context) {}
}

private final class QRScannerViewController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
  var onCodeDetected: ((String) -> Void)?
  var onFailure: ((String) -> Void)?

  private let session = AVCaptureSession()
  private var previewLayer: AVCaptureVideoPreviewLayer?
  private var didEmit = false

  override func viewDidLoad() {
    super.viewDidLoad()
    view.backgroundColor = .black
    checkAndConfigureCamera()
  }

  override func viewDidLayoutSubviews() {
    super.viewDidLayoutSubviews()
    previewLayer?.frame = view.bounds
  }

  override func viewWillDisappear(_ animated: Bool) {
    super.viewWillDisappear(animated)
    if session.isRunning {
      DispatchQueue.global(qos: .userInitiated).async { [weak self] in
        self?.session.stopRunning()
      }
    }
  }

  private func checkAndConfigureCamera() {
    switch AVCaptureDevice.authorizationStatus(for: .video) {
    case .authorized:
      configureSession()
    case .notDetermined:
      AVCaptureDevice.requestAccess(for: .video) { [weak self] granted in
        DispatchQueue.main.async {
          if granted {
            self?.configureSession()
          } else {
            self?.onFailure?("未授予相机权限，请在系统设置中允许 Clash Party 使用相机，或直接粘贴同步链接。")
          }
        }
      }
    default:
      onFailure?("未授予相机权限，请在系统设置中允许 Clash Party 使用相机，或直接粘贴同步链接。")
    }
  }

  private func configureSession() {
    guard let device = AVCaptureDevice.default(for: .video),
          let input = try? AVCaptureDeviceInput(device: device),
          session.canAddInput(input) else {
      onFailure?("当前设备无法打开后置摄像头，可直接粘贴同步链接。")
      return
    }
    session.addInput(input)

    let output = AVCaptureMetadataOutput()
    guard session.canAddOutput(output) else {
      onFailure?("无法初始化二维码识别器。")
      return
    }
    session.addOutput(output)
    output.setMetadataObjectsDelegate(self, queue: .main)
    output.metadataObjectTypes = [.qr]

    let layer = AVCaptureVideoPreviewLayer(session: session)
    layer.videoGravity = .resizeAspectFill
    layer.frame = view.bounds
    view.layer.addSublayer(layer)
    previewLayer = layer

    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      self?.session.startRunning()
    }
  }

  func metadataOutput(
    _ output: AVCaptureMetadataOutput,
    didOutput metadataObjects: [AVMetadataObject],
    from connection: AVCaptureConnection
  ) {
    guard !didEmit,
          let first = metadataObjects.first as? AVMetadataMachineReadableCodeObject,
          let value = first.stringValue,
          !value.isEmpty else {
      return
    }
    didEmit = true
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      self?.session.stopRunning()
    }
    onCodeDetected?(value)
  }
}
